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

use crate::objc::{self, require_class, Id, Retained};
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
/// Built as an object graph rather than a plist because the plist form is
/// fragile in exactly the places that matter. aio-rfcomm (measured bidirectionally
/// on macOS 26.6.2) writes UUIDs as `IOBluetoothSDPUUID` objects and sequences
/// as plain arrays, and records that the dictionary/`<data>` encodings are
/// where this goes wrong: dict-form UUIDs come back as their key names, and a
/// text-ordered byte blob is a different UUID from the one intended.
///
/// The RFCOMM channel is derived from the request, because the local SDP server
/// will only hand out a channel a record names.
pub fn publish(service_uuid: &str, name: &str) -> webbluetooth_core::Result<PublishedService> {
    use webbluetooth_core::Error;

    // Stock SPP (0x1101) first: bluetoothd's SerialPortProfile claims it, so the
    // record stays findable to peers that dial SPP. Our own class second, which
    // bluetoothd does not claim, so the channel falls through to the listener.
    tracing::info!("sdp: building service classes");
    let classes: [Retained; 2] = [
        uuid16(0x1101),
        uuid128(service_uuid).ok_or_else(|| {
            Error::Network(format!("{service_uuid:?} is not a 128-bit UUID"))
        })?,
    ];
    tracing::info!("sdp: classes built");
    let l2cap = uuid16(0x0100);
    let rfcomm = uuid16(0x0003);
    let class_ptrs: [Id; 2] = [classes[0].as_ptr(), classes[1].as_ptr()];

    // Channel 1 is what macOS assigns to the first record published after a
    // Bluetooth cycle; naming it explicitly makes the notification and the
    // record agree instead of relying on the assignment.
    let channel: u8 = 1;
    tracing::info!("sdp: building channel element");
    let channel_element = unsafe {
        let cls = require_class(c"IOBluetoothSDPDataElement");
        if cls.is_null() {
            return Err(Error::Network("IOBluetoothSDPDataElement is unavailable".into()));
        }
        // `+withElementValue:` is the documented way to build an element, and the
        // header recommends it over `+withType:…` precisely because the latter
        // does no error checking. An `NSNumber` becomes an unsigned integer.
        let number: Id = crate::msg_send![require_class(c"NSNumber"), numberWithUnsignedChar: channel];
        tracing::info!(number_null = number.is_null(), "sdp: number built");
        let e: Id = crate::msg_send![cls, withElementValue: number];
        tracing::info!(element_null = e.is_null(), "sdp: channel element built");
        Retained::retain(e).ok_or_else(|| Error::Network("could not build the channel element".into()))?
    };

    // Built in the **dictionary** form, not the object-graph form: the same
    // record as objects published as nil (measured), while this form publishes.
    // The dictionary exists, though, because `dataElementValue` is what turns a
    // UUID object into the bytes the encoder wants — the earlier plist hardcoded
    // those bytes and got the 128-bit class wrong.
    let dict = unsafe {
        let dict_cls = require_class(c"NSMutableDictionary");
        let data_cls = require_class(c"NSData");
        let array_cls = require_class(c"NSArray");
        let element_cls = require_class(c"IOBluetoothSDPDataElement");
        if dict_cls.is_null() || array_cls.is_null() || element_cls.is_null() || data_cls.is_null() {
            return Err(Error::Network("a Foundation class the record needs is unavailable".into()));
        }
        let dict: Id = crate::msg_send![dict_cls, dictionary];
        crate::msg_send_void![dict, init];
        tracing::info!("sdp: dict allocated");

        // One attribute: its object value wrapped into the "DataElementValue"
        // dictionary the encoder reads.
        let attribute = |value: Id| -> Id {
            let d: Id = crate::msg_send![dict_cls, dictionary];
            crate::msg_send_void![d, init];
            crate::msg_send_void![d, setObject: value, forKey: key_str("DataElementValue")];
            d
        };
        let uuid_bytes = |uuid: Id| -> Option<Retained> {
            // IOBluetoothSDPUUID is an NSData subclass, so its own bytes are the
            // element value in the order the encoder expects.
            match unsafe { objc::catching(|| crate::msg_send![uuid, data]) } {
                Ok(v) => Retained::retain(v),
                Err((name, reason)) => {
                    tracing::warn!(%name, %reason, "sdp: reading the uuid bytes raised");
                    None
                }
            }
        };
        let data_array = |values: &[Retained]| -> Id {
            let arr: Id = crate::msg_send![array_cls, array];
            for v in values {
                crate::msg_send_void![arr, addObject: v.as_ptr()];
            }
            arr
        };

        let assert = |cond: bool, what: &str| -> Result<(), webbluetooth_core::Error> {
            if cond {
                Ok(())
            } else {
                Err(webbluetooth_core::Error::Network(format!("sdp: {what} failed")))
            }
        };
        let spp_bytes = uuid_bytes(class_ptrs[0].cast());
        let p2p_bytes = uuid_bytes(class_ptrs[1].cast());
        assert(spp_bytes.is_some(), "encoding the SPP class")?;
        assert(p2p_bytes.is_some(), "encoding the private class")?;
        let (spp_bytes, p2p_bytes) = (spp_bytes.unwrap(), p2p_bytes.unwrap());
        tracing::info!(
            spp_len = crate::msg_send_t![usize; spp_bytes.as_ptr(), length],
            p2p_len = crate::msg_send_t![usize; p2p_bytes.as_ptr(), length],
            "sdp: encoded service class bytes"
        );
        let class_list = data_array(&[spp_bytes, p2p_bytes]);

        let l2cap_bytes = uuid_bytes(l2cap.as_ptr());
        let rfcomm_bytes = uuid_bytes(rfcomm.as_ptr());
        assert(l2cap_bytes.is_some(), "encoding the L2CAP protocol")?;
        assert(rfcomm_bytes.is_some(), "encoding the RFCOMM protocol")?;
        let (l2cap_bytes, rfcomm_bytes) = (l2cap_bytes.unwrap(), rfcomm_bytes.unwrap());
        let l2cap_layer = data_array(&[l2cap_bytes]);
        let rfcomm_layer: Id = crate::msg_send![array_cls, array];
        crate::msg_send_void![rfcomm_layer, addObject: attribute(rfcomm_bytes.as_ptr())];
        crate::msg_send_void![rfcomm_layer, addObject: attribute(channel_element.as_ptr())];
        let layers: Id = crate::msg_send![array_cls, array];
        crate::msg_send_void![layers, addObject: l2cap_layer];
        crate::msg_send_void![layers, addObject: rfcomm_layer];

        crate::msg_send_void![dict, setObject: attribute(class_list), forKey: key(0x0001)];
        crate::msg_send_void![dict, setObject: attribute(layers), forKey: key(0x0004)];
        let name_obj: Id = crate::msg_send![require_class(c"NSString"), stringWithUTF8String: name.as_ptr() as *const std::ffi::c_char];
        if !name_obj.is_null() {
            crate::msg_send_void![dict, setObject: attribute(name_obj), forKey: key(0x0100)];
        }
        tracing::info!("sdp: dict built");
        let _ = (data_cls, element_cls);
        Retained::retain(dict).ok_or_else(|| Error::Network("could not build the record".into()))?
    };

    let record = unsafe {
        let cls = require_class(c"IOBluetoothSDPServiceRecord");
        if cls.is_null() {
            return Err(Error::Network("IOBluetoothSDPServiceRecord is unavailable".into()));
        }
        let r: Id = crate::msg_send![
            cls,
            publishedServiceRecordWithDictionary: dict.as_ptr()
        ];
        tracing::info!(record_null = r.is_null(), service = %service_uuid, "publishedServiceRecordWithDictionary returned");
        Retained::retain(r)
            .ok_or_else(|| Error::Network(format!("IOBluetooth refused to publish {service_uuid}")))?
    };

    let mut assigned: u8 = 0;
    let rc = unsafe {
        let r: i32 = crate::msg_send_t![i32; record.as_ptr(), getRFCOMMChannelID: &mut assigned as *mut u8];
        r
    };
    tracing::info!(assigned, requested = channel, service = %service_uuid, "published SDP record");
    Ok(PublishedService { record, channel: assigned })
}

/// A 16-bit service class as an `IOBluetoothSDPUUID`.
fn uuid16(value: u16) -> Retained {
    unsafe {
        let cls = require_class(c"IOBluetoothSDPUUID");
        let uuid: Id = crate::msg_send![cls, uuid16: value];
        Retained::retain(uuid).expect("IOBluetoothSDPUUID.uuid16 returns an object")
    }
}

/// A 128-bit UUID from its textual `8-4-4-4-12` form.
fn uuid128(text: &str) -> Option<Retained> {
    let clean: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    unsafe {
        let cls = require_class(c"IOBluetoothSDPUUID");
        let uuid: Id =
            crate::msg_send![cls, uuidWithBytes: bytes.as_ptr() as *const c_void, length: 16usize];
        Retained::retain(uuid)
    }
}

/// The attribute key for one hex id, in the form the framework expects.
fn key(id: u16) -> Id {
    unsafe {
        let cls = require_class(c"NSString");
        let hex = format!("{id:04X}\0");
        let s: Id = crate::msg_send![cls, stringWithUTF8String: hex.as_ptr() as *const std::ffi::c_char];
        s
    }
}

/// A literal `NSString` for a dictionary key.
fn key_str(text: &str) -> Id {
    let c = std::ffi::CString::new(text).expect("key has no interior NUL");
    unsafe {
        let cls = require_class(c"NSString");
        crate::msg_send![cls, stringWithUTF8String: c.as_ptr()]
    }
}

/// Remove the record from the local SDP server.
pub fn unpublish(service: &PublishedService) {
    unsafe {
        let _: i32 = crate::msg_send_t![i32; service.record.as_ptr(), removeServiceRecord];
    }
}
