//! Publishing an SDP service record on macOS, which is what actually makes the
//! stack host an RFCOMM channel.
//!
//! `registerForChannelOpenNotifications` only *observes* channels; on its own it
//! creates no local port. Measured: Windows dials, bluetoothd answers
//! `SerialPortProfile RFCOMM Connection Successful`, then fails with
//! `Writing data to Local port ... rxBuf is null` — nothing is there to receive.
//!
//! `IOBluetoothSDPServiceRecord.publishedServiceRecord(with:)` adds the service
//! to the local SDP server and, per Apple's documentation, "if the service
//! record handle, L2CAP PSM or RFCOMM channel ID specified in the dictionary are
//! in use, an alternate one will be assigned" — so the channel number is the
//! system's to choose and must be read back with `getRFCOMMChannelID`.
//!
//! Each attribute is keyed by its hex ID and holds `IOBluetooth` data elements.
//! The record is built as an object graph — see [`publish`] for why the plist
//! form is avoided.

use crate::objc::{require_class, Id, Retained};
use std::ffi::c_void;

/// The service class the agent publishes under, so its own dialer can ask for
/// exactly the record it published instead of guessing a channel.
pub const P2P_RFCOMM_SERVICE_UUID: &str = "b7a3f9c5-4e2d-5a86-9c7b-1d0e6f5a4b3d";

/// A published SDP service. The record must outlive its listener: dropping it
/// removes the service from the local SDP server.
pub struct PublishedService {
    record: Retained,
    channel: u8,
}

impl PublishedService {
    /// The RFCOMM channel the system assigned to this service.
    pub fn channel(&self) -> u8 {
        self.channel
    }
}

impl std::fmt::Debug for PublishedService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishedService")
            .field("channel", &self.channel)
            .finish()
    }
}

/// A Serial Port Profile record in the dictionary form
/// `publishedServiceRecordWithDictionary:` accepts.
///
/// Two things shape this, both measured on macOS 27.2.1:
///
/// * The plist form publishes. The same record written as an object graph (UUID
///   objects and arrays, as aio-rfcomm does on macOS 26.6.2) is refused with
///   `nil` here.
/// * The `<data>` blobs are the UUIDs' own bytes. Hand-writing them from the
///   textual form published a *different* UUID (`bba3f9c5-…` for
///   `b7a3f9c5-…`), so they are taken from `IOBluetoothSDPUUID` itself.
///
/// The channel is written explicitly so the record and the channel-open
/// notification agree on a number instead of relying on the system's choice.
///
/// `channel` is asked for explicitly rather than letting the system pick: macOS
/// keeps a channel it has served on until Bluetooth cycles, and reusing one can
/// yield no callback at all, so the caller is given the choice.
pub fn publish(
    service_uuid: &str,
    name: &str,
    channel: u8,
) -> webbluetooth_core::Result<PublishedService> {
    use webbluetooth_core::Error;

    // Named so the record and the notification agree.
    let p2p = unsafe { uuid128(service_uuid)? };

    let p2p = unsafe { uuid128(service_uuid)? };
    let l2cap = unsafe { uuid16(0x0100) };
    let rfcomm = unsafe { uuid16(0x0003) };

    // `IOBluetoothSDPUUID` *is* an `NSData` subclass, so its bytes are read
    // through the inherited `bytes`/`length`. It does **not** declare `-data`:
    // sending that selector raised an unrecognised-message exception, which
    // aborts the process (measured).
    let b64 = |uuid: &Retained| unsafe {
        let bytes: *const u8 = crate::msg_send_t![*const u8; uuid.as_ptr(), bytes];
        let len: usize = crate::msg_send_t![usize; uuid.as_ptr(), length];
        if bytes.is_null() || len == 0 {
            return Err(Error::Network("a UUID object exposed no bytes".into()));
        }
        Ok(plist_base64(core::slice::from_raw_parts(bytes, len)))
    };

    let p2p_b64 = b64(&p2p)?;
    let (l2cap_b64, rfcomm_b64) = (b64(&l2cap)?, b64(&rfcomm)?);
    tracing::info!(p2p = %p2p_b64, "sdp: encoded service class bytes");

    // The service class list carries **only** the private class. Listing the
    // stock SPP class (`1101`) alongside it makes bluetoothd's own
    // `SerialPortProfile` claim the record: it accepts the inbound channel and
    // hands the bytes to its private pseudo-terminal, so the channel-open
    // notification we registered never fires (measured — the daemon logs
    // `SerialPortProfile RFCOMM Connection Successful` at the moment the peer's
    // dial opens).

    let text = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>0001 - ServiceClassIDList</key>
	<array>
		<data>{p2p_b64}</data>
	</array>
	<key>0004 - ProtocolDescriptorList</key>
	<array>
		<array>
			<data>{l2cap_b64}</data>
		</array>
		<array>
			<data>{rfcomm_b64}</data>
			<dict>
				<key>DataElementSize</key><integer>1</integer>
				<key>DataElementType</key><integer>1</integer>
				<key>DataElementValue</key><integer>{channel}</integer>
			</dict>
		</array>
	</array>
	<key>0005 - BrowseGroupList</key>
	<array><data>EAI=</data></array>
	<key>0006 - LanguageBaseAttributeIDList</key>
	<array>
		<dict>
			<key>DataElementSize</key><integer>2</integer>
			<key>DataElementType</key><integer>1</integer>
			<key>DataElementValue</key><integer>25966</integer>
		</dict>
		<dict>
			<key>DataElementSize</key><integer>2</integer>
			<key>DataElementType</key><integer>1</integer>
			<key>DataElementValue</key><integer>106</integer>
		</dict>
		<dict>
			<key>DataElementSize</key><integer>2</integer>
			<key>DataElementType</key><integer>1</integer>
			<key>DataElementValue</key><integer>256</integer>
		</dict>
	</array>
	<key>0009 - BluetoothProfileDescriptorList</key>
	<array>
		<array>
			<data>{p2p_b64}</data>
			<dict>
				<key>DataElementSize</key><integer>2</integer>
				<key>DataElementType</key><integer>1</integer>
				<key>DataElementValue</key><integer>256</integer>
			</dict>
		</array>
	</array>
	<key>0100 - ServiceName</key>
	<dict>
		<key>DataElementType</key><integer>4</integer>
		<key>DataElementValue</key><string>{name}</string>
	</dict>
</dict>
</plist>
"#
    );

    let service_dict = unsafe {
        let data: Id = crate::msg_send![
            require_class(c"NSData"),
            dataWithBytes: text.as_ptr() as *const c_void,
            // `-initWithBytes:length:` takes an NSUInteger, so `usize` is right
            // here; only the IOBluetooth `unsigned` parameters are 32-bit.
            length: text.len()
        ];
        let data = Retained::retain(data)
            .ok_or_else(|| Error::Network("could not build NSData".into()))?;
        let cls = require_class(c"NSPropertyListSerialization");
        if cls.is_null() {
            return Err(Error::Network("NSPropertyListSerialization is unavailable".into()));
        }
        let mut err: Id = std::ptr::null_mut();
        let dict: Id = crate::msg_send![
            cls,
            propertyListWithData: data.as_ptr(),
            options: 0usize,
            format: std::ptr::null_mut::<usize>(),
            error: &mut err as *mut Id
        ];
        Retained::retain(dict)
            .ok_or_else(|| Error::Network("could not parse the SDP service plist".into()))?
    };

    let record = unsafe {
        let cls = require_class(c"IOBluetoothSDPServiceRecord");
        if cls.is_null() {
            return Err(Error::Network("IOBluetoothSDPServiceRecord is unavailable".into()));
        }
        let r: Id = crate::msg_send![cls, publishedServiceRecordWithDictionary: service_dict.as_ptr()];
        Retained::retain(r)
            .ok_or_else(|| Error::Network(format!("IOBluetooth refused to publish {service_uuid}")))?
    };

    let mut assigned: u8 = 0;
    unsafe {
        let _: i32 = crate::msg_send_t![i32; record.as_ptr(), getRFCOMMChannelID: &mut assigned as *mut u8];
    }
    tracing::info!(assigned, requested = channel, service = %service_uuid, "published SDP record");
    Ok(PublishedService { record, channel: assigned })
}

/// The UUID's bytes, base64-encoded.
fn plist_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A 16-bit service class as an `IOBluetoothSDPUUID`.
unsafe fn uuid16(value: u16) -> Retained {
    let uuid: Id = crate::msg_send![require_class(c"IOBluetoothSDPUUID"), uuid16: value];
    Retained::retain(uuid).expect("IOBluetoothSDPUUID.uuid16 returns an object")
}

/// A 128-bit UUID from its textual `8-4-4-4-12` form.
unsafe fn uuid128(text: &str) -> webbluetooth_core::Result<Retained> {
    let clean: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 32 {
        return Err(webbluetooth_core::Error::Network(format!(
            "{text:?} is not a 128-bit UUID"
        )));
    }
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| webbluetooth_core::Error::Network(format!("{text:?} is not hex")))?;
    }
    let uuid: Id = crate::msg_send![
        require_class(c"IOBluetoothSDPUUID"),
        uuidWithBytes: bytes.as_ptr() as *const c_void,
        // The header declares `length:(unsigned)` — 32-bit. Passing `usize`
        // (64-bit) makes the callee read the argument at the wrong width, and
        // that is where the raised exception came from.
        length: 16u32
    ];
    Retained::retain(uuid)
        .ok_or_else(|| webbluetooth_core::Error::Network(format!("could not build {text}")))
}

/// Remove the record from the local SDP server.
pub fn unpublish(service: &PublishedService) {
    unsafe {
        let _: i32 = crate::msg_send_t![i32; service.record.as_ptr(), removeServiceRecord];
    }
}
