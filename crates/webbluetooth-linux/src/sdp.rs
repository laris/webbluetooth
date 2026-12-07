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
        let (body, consumed) = sequence_body_with_len(payload)
            .ok_or("invalid SDP record sequence")?;
        records.push(SdpServiceRecord::parse_attribute_list(body).map_err(|e| e.to_string())?);
        payload = &payload[consumed..];
    }
    Ok(records)
}

/// [`sequence_body`] plus how many bytes the whole element occupied.
fn sequence_body_with_len(bytes: &[u8]) -> Option<(&[u8], usize)> {
    let header = *bytes.first()?;
    if header != 0x35 {
        return None;
    }
    let (length, header_len) = match header & 7 {
        5 => (*bytes.get(1)? as usize, 2usize),
        6 => (u16::from_be_bytes([*bytes.get(1)?, *bytes.get(2)?]) as usize, 3),
        7 => (
            u32::from_be_bytes([
                *bytes.get(1)?,
                *bytes.get(2)?,
                *bytes.get(3)?,
                *bytes.get(4)?,
            ]) as usize,
            5,
        ),
        _ => return None,
    };
    let end = header_len.checked_add(length)?;
    Some((bytes.get(header_len..end)?, end))
}

/// If `bytes` starts with a DataElementSequence (`0x35`), return the sequence's
/// contents. `None` when it does not start with one.
///
/// The size descriptor lives in the **header byte's low three bits**, not in the
/// byte after it. `0x35` is type 6 (sequence) with descriptor 5, which means
/// "the next byte is the length" — so `35 39` is a sequence of 57 bytes. Reading
/// `0x39` as if it were a descriptor was the error.
fn sequence_body(bytes: &[u8]) -> Option<&[u8]> {
    sequence_body_with_len(bytes).map(|(body, _)| body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real `AttributeList` from a Windows peer, captured over the air:
    ///
    /// ```text
    /// 35 39                                    AttributeList, 0x39 = 57 bytes
    ///   35 37                                  record, 0x37 = 55 bytes
    ///     09 0000                              attribute id 0x0000 (UInt16)
    ///     0A 0000 001E                         ServiceRecordHandle = 0x1E
    ///     09 0001  35 11 1C <16-byte UUID>     ServiceClassIDList (SPP)
    ///     ...
    /// ```
    const WINDOWS_ATTRIBUTE_LIST: &[u8] = &[
        0x35, 0x39, 0x35, 0x37, 0x09, 0x00, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x1e, 0x09, 0x00, 0x01,
        0x35, 0x11, 0x1c, 0x00, 0x00, 0x11, 0x01, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80,
        0x5f, 0x9b, 0x34, 0xfb, 0x09, 0x00, 0x04, 0x35, 0x0c, 0x35, 0x03, 0x19, 0x01, 0x00, 0x35,
        0x05, 0x19, 0x00, 0x03, 0x08, 0x04, 0x09, 0x00, 0x05, 0x35, 0x03, 0x19, 0x10, 0x02,
    ];

    #[test]
    fn sequence_body_reads_the_length_from_the_header_descriptor() {
        // 0x35 is type 6 with descriptor 5: the next byte is the length.
        let body = sequence_body(WINDOWS_ATTRIBUTE_LIST).expect("an AttributeList");
        assert_eq!(body.len(), 0x39);
        assert_eq!(body[0], 0x35, "the body starts with the record sequence");
    }

    #[test]
    fn parses_a_windows_attribute_list_into_one_record() {
        let records = parse_records(WINDOWS_ATTRIBUTE_LIST).expect("parse");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].get(0x0000).is_some(), true, "ServiceRecordHandle");
        let classes = records[0].service_class_uuids();
        assert_eq!(
            classes.iter().map(|u| u.as_str().to_string()).collect::<Vec<_>>(),
            vec!["00001101-0000-1000-8000-00805f9b34fb".to_string()],
            "SPP in the ServiceClassIDList"
        );
    }

    #[test]
    fn rfcomm_channel_is_read_out_of_the_protocol_descriptor_list() {
        let records = parse_records(WINDOWS_ATTRIBUTE_LIST).expect("parse");
        assert_eq!(records[0].rfcomm_channel(), Some(4));
    }
}
