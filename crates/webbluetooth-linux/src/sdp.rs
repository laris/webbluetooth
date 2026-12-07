//! Bluetooth Classic SDP queries over the BR/EDR SDP L2CAP PSM.

use crate::sys::{
    close, connect, errno, parse_address, read, socket, SockAddrL2, AF_BLUETOOTH, BTPROTO_L2CAP,
    SOCK_SEQPACKET,
};
use webbluetooth_core::{BluetoothUuid, SdpServiceRecord};

const SDP_PSM: u16 = 0x0001;
const SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x06;
const SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x07;

/// Query SDP service records from a Classic peer by service UUID.
///
/// This is Linux-only and requires a Classic address. The query uses SDP's
/// standard ServiceSearchAttribute transaction and follows continuation state
/// responses until the peer completes the result.
pub fn query(address: &str, service: BluetoothUuid) -> Result<Vec<SdpServiceRecord>, String> {
    let peer =
        parse_address(address).ok_or_else(|| format!("{address:?} is not a Bluetooth address"))?;
    let fd = unsafe { socket(AF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP) };
    if fd < 0 {
        return Err(format!("could not create SDP socket (errno {})", errno()));
    }
    let target = SockAddrL2 {
        family: AF_BLUETOOTH as u16,
        psm: SDP_PSM.to_le(),
        bdaddr: peer,
        cid: 0,
        bdaddr_type: 0,
    };
    if unsafe { connect(fd, &target, std::mem::size_of::<SockAddrL2>() as u32) } < 0 {
        unsafe { close(fd) };
        return Err(format!(
            "could not connect to SDP on {address} (errno {})",
            errno()
        ));
    }
    let result = query_connected(fd, service);
    unsafe { close(fd) };
    result
}

fn query_connected(fd: i32, service: BluetoothUuid) -> Result<Vec<SdpServiceRecord>, String> {
    // Transaction IDs start at 0, as sdptool's do. Windows answers a
    // non-zero first request with an error PDU, so this is not cosmetic.
    let mut transaction = 0u16;
    let mut continuation = Vec::new();
    let mut records = Vec::new();
    loop {
        let request = request(transaction, service, &continuation);
        let written = unsafe { crate::sys::write(fd, request.as_ptr(), request.len()) };
        if written != request.len() as isize {
            return Err(format!("SDP request failed (errno {})", errno()));
        }
        let mut buffer = vec![0u8; 65535];
        let length = unsafe { read(fd, buffer.as_mut_ptr(), buffer.len()) };
        if length < 0 {
            return Err(format!("SDP response failed (errno {})", errno()));
        }
        let response = &buffer[..length as usize];
        let (payload, next) = response_payload(response, transaction)?;
        records.extend(parse_records(payload)?);
        if next.is_empty() {
            return Ok(records);
        }
        continuation = next;
        transaction = transaction.wrapping_add(1);
    }
}

/// A `ServiceSearchAttributeRequest` in the order the spec (and sdptool) use:
///
/// ```text
/// ServiceSearchPattern  (DataElementSequence of UUIDs)
/// MaximumAttributeByteCount (uint16)
/// AttributeIDList       (DataElementSequence of AttributeIDRange)
/// ContinuationState     (length byte + bytes)
/// ```
///
/// The maximum-byte-count field sits **between** the pattern and the attribute
/// list. Putting it after the list — or omitting it — is answered with
/// `SDP_ERROR_INVALID_SYNTAX` (0x01/0x0003), which surfaced as "invalid SDP
/// response PDU" because only 0x07 was accepted.
fn request(transaction: u16, service: BluetoothUuid, continuation: &[u8]) -> Vec<u8> {
    let uuid = uuid_element(service);
    let mut search_pattern = vec![0x35, uuid.len() as u8];
    search_pattern.extend_from_slice(&uuid);
    let mut parameters = search_pattern;
    parameters.extend_from_slice(&0xFFFFu16.to_be_bytes());
    let attribute_range = [0x35, 0x05, 0x0a, 0x00, 0x00, 0xff, 0xff];
    parameters.extend_from_slice(&attribute_range);
    parameters.push(continuation.len() as u8);
    parameters.extend_from_slice(continuation);
    let mut packet = vec![SERVICE_SEARCH_ATTRIBUTE_REQUEST];
    packet.extend_from_slice(&transaction.to_be_bytes());
    packet.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    packet.extend_from_slice(&parameters);
    packet
}

fn uuid_element(service: BluetoothUuid) -> Vec<u8> {
    if let Some(value) = service.as_u16() {
        vec![0x19, (value >> 8) as u8, value as u8]
    } else {
        let hex = service.as_str().replace('-', "");
        let mut bytes = Vec::with_capacity(17);
        bytes.push(0x1c);
        for index in (0..32).step_by(2) {
            bytes.push(u8::from_str_radix(&hex[index..index + 2], 16).unwrap_or(0));
        }
        bytes
    }
}

fn response_payload(response: &[u8], transaction: u16) -> Result<(&[u8], Vec<u8>), String> {
    if response.len() < 5 {
        return Err(format!("truncated SDP response ({} bytes)", response.len()));
    }
    // Report the peer's own error PDU instead of calling it "invalid": an SDP
    // ErrorResponse (0x01) carries the reason code the peer chose.
    if response[0] == 0x01 && response.len() >= 7 {
        let code = u16::from_be_bytes([response[5], response[6]]);
        let name = match code {
            0x0001 => "invalid SDP version",
            0x0002 => "invalid service record handle",
            0x0003 => "invalid syntax",
            0x0004 => "invalid PDU size",
            0x0005 => "invalid continuation state",
            _ => "unknown SDP error",
        };
        return Err(format!("peer answered SDP error 0x{code:04x} ({name})"));
    }
    if response[0] != SERVICE_SEARCH_ATTRIBUTE_RESPONSE {
        return Err(format!(
            "unexpected SDP PDU type 0x{:02x} ({} bytes)",
            response[0],
            response.len()
        ));
    }
    if u16::from_be_bytes([response[1], response[2]]) != transaction {
        return Err("unexpected SDP transaction ID".into());
    }
    let parameters = u16::from_be_bytes([response[3], response[4]]) as usize;
    if response.len() < 5 + parameters || parameters < 3 {
        return Err("truncated SDP response".into());
    }
    let byte_count = u16::from_be_bytes([response[5], response[6]]) as usize;
    if parameters < 2 + byte_count + 1 || response.len() < 7 + byte_count {
        return Err("invalid SDP attribute byte count".into());
    }
    let continuation_offset = 7 + byte_count;
    let continuation_length = response[continuation_offset] as usize;
    if response.len() < continuation_offset + 1 + continuation_length {
        return Err("truncated SDP continuation state".into());
    }
    Ok((
        &response[7..7 + byte_count],
        response[continuation_offset + 1..continuation_offset + 1 + continuation_length].to_vec(),
    ))
}

/// Parse the `AttributeList` payload of a ServiceSearchAttributeResponse.
///
/// The payload is the value of attribute `0x0200` (`AttributeList`): a
/// DataElementSequence **wrapping the records**. Each record inside it is
/// itself a DataElementSequence of attribute id/value pairs. Parsing the
/// payload as back-to-back records read the wrapper's header as a record length
/// and failed — the two levels have to be distinguished, not collapsed.
fn parse_records(payload: &[u8]) -> Result<Vec<SdpServiceRecord>, String> {
    // One unwrap: the AttributeList wrapper. What remains is records.
    let inner = sequence_body(payload).ok_or("SDP payload is not an AttributeList")?;
    let mut payload = inner;
    let mut records = Vec::new();
    while !payload.is_empty() {
        let body = sequence_body(payload).ok_or("invalid SDP record sequence")?;
        let consumed = payload.len() - body.len();
        records.push(SdpServiceRecord::parse_attribute_list(body).map_err(|e| e.to_string())?);
        payload = &payload[consumed..];
    }
    Ok(records)
}

/// If `bytes` starts with a DataElementSequence header (`0x35`), return the
/// sequence's contents. `None` when it does not start with one.
fn sequence_body(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 2 || bytes[0] != 0x35 {
        return None;
    }
    let (length, header) = match bytes[1] {
        n @ 0..=4 => (1usize << n, 2usize),
        5 => (bytes.get(2).copied()? as usize, 3usize),
        6 => (
            u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]) as usize,
            4usize,
        ),
        7 => (
            u32::from_be_bytes([
                *bytes.get(2)?,
                *bytes.get(3)?,
                *bytes.get(4)?,
                *bytes.get(5)?,
            ]) as usize,
            6usize,
        ),
        _ => return None,
    };
    bytes.get(header..header + length)
}
