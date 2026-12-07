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
//! Each attribute is keyed by a string beginning with its hex ID and its value is
//! an `IOBluetoothSDPDataElement` dictionary, so the whole record is expressible
//! as a plist — which is how Apple's own example builds it.

use crate::objc::{self, require_class, Id, Retained};

/// A Serial Port Profile record as an Apple service dictionary (XML plist).
///
/// Attribute numbers follow the Bluetooth SIG: 0x0001 service class list,
/// 0x0004 protocol descriptor list, 0x0100 service name. No RFCOMM channel is
/// pinned — the system assigns one (see the module docs).
///
/// The service class is a **private** UUID, not the stock SPP one. With
/// `00001101`, bluetoothd's built-in `SerialPortProfile` treats the record as
/// its own: it accepts the inbound RFCOMM channel itself and the bytes go to
/// its internal pseudo-terminal (measured: `SerialPortProfile RFCOMM
/// Connection Successful`, then `BTLocalIncomingSerialPort found Pseudo Term`,
/// and our channel-open notification never fires — no channel is left for
/// IOBluetooth to report). Under a UUID bluetoothd does not claim, the channel
/// falls through to the IOBluetooth listener instead.
///
/// The class `<data>` blobs are base64 of the raw 16-byte little-endian
/// **Bluetooth wire order** of the UUID, not the textual field order: the
/// service class for B7A3F9C5-… is `Ti1ahpx7HQ5vWks9t6P5xQ==`. Encoding the
/// textual bytes instead yields a different UUID (`bba3f9c5-…`), which no
/// dialer knows; that mistake was measured here, not assumed.
///
/// `EQE=` is the stock SPP class `1101`. Both classes are listed: a dial of
/// the stock UUID is what bluetoothd's `SerialPortProfile` claims, so the
/// record stays findable the way every other peer expects, and the private
/// class is the one bluetoothd does not claim, so the channel is left to the
/// IOBluetooth listener. One record means one channel for both dial styles.
/// A Serial Port Profile record as an Apple service dictionary (XML plist).
///
/// UUIDs and fixed-size integers are raw base64 `<data>` blobs, not strings: this
/// is the exact shape `publishedServiceRecordWithDictionary:` accepts, taken
/// from pybluez's working `SerialPortDictionary.plist`. Encoding them as
/// `DataElementType=UUID` strings is rejected by IOBluetooth (measured: the call
/// returns nil). The RFCOMM channel is deliberately absent, so the system
/// assigns one — see the module docs.
const SPP_RECORD_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>0001 - ServiceClassIDList</key>
	<array>
		<data>
		EQE=
		</data>
		<data>
		Ti1ahpx7HQ5vWks9t6P5xQ==
		</data>
	</array>
	<key>0004 - ProtocolDescriptorList</key>
	<array>
		<array>
			<data>
			AQA=
			</data>
		</array>
		<array>
			<data>
			AAM=
			</data>
			<dict>
				<key>DataElementSize</key>
				<integer>1</integer>
				<key>DataElementType</key>
				<integer>1</integer>
				<key>DataElementValue</key>
				<integer>3</integer>
			</dict>
		</array>
	</array>
	<key>0005 - BrowseGroupList</key>
	<array>
		<data>
		EAI=
		</data>
	</array>
	<key>0006 - LanguageBaseAttributeIDList</key>
	<array>
		<dict>
			<key>DataElementSize</key>
			<integer>2</integer>
			<key>DataElementType</key>
			<integer>1</integer>
			<key>DataElementValue</key>
			<integer>25966</integer>
		</dict>
		<dict>
			<key>DataElementSize</key>
			<integer>2</integer>
			<key>DataElementType</key>
			<integer>1</integer>
			<key>DataElementValue</key>
			<integer>106</integer>
		</dict>
		<dict>
			<key>DataElementSize</key>
			<integer>2</integer>
			<key>DataElementType</key>
			<integer>1</integer>
			<key>DataElementValue</key>
			<integer>256</integer>
		</dict>
	</array>
	<key>0009 - BluetoothProfileDescriptorList</key>
	<array>
		<array>
			<data>
			EQE=
			</data>
			<dict>
				<key>DataElementSize</key>
				<integer>2</integer>
				<key>DataElementType</key>
				<integer>1</integer>
				<key>DataElementValue</key>
				<integer>256</integer>
			</dict>
		</array>
	</array>
	<key>0100 - ServiceName</key>
	<dict>
		<key>DataElementType</key>
		<integer>4</integer>
		<key>DataElementValue</key>
		<string>P2PBT-DATA</string>
	</dict>
</dict>
</plist>
"#;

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

/// Publish a Serial Port Profile record and return the channel it was given.
pub fn publish_spp() -> webbluetooth_core::Result<PublishedService> {
    use webbluetooth_core::Error;

    let text = SPP_RECORD_PLIST;
    let service_dict = unsafe {
        let data_cls = require_class(c"NSData");
        if data_cls.is_null() {
            return Err(Error::Network("NSData is unavailable".into()));
        }
        let raw: Id = crate::msg_send![
            data_cls,
            dataWithBytes: text.as_ptr() as *const core::ffi::c_void,
            length: text.len()
        ];
        let data = Retained::retain(raw)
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
        let r: Id = crate::msg_send![
            cls,
            publishedServiceRecordWithDictionary: service_dict.as_ptr()
        ];
        Retained::retain(r)
            .ok_or_else(|| Error::Network("IOBluetooth refused to publish the SPP record".into()))?
    };

    // The system picks the channel, so read back what it chose.
    let mut channel: u8 = 0;
    let rc = unsafe {
        let r: i32 = crate::msg_send_t![
            i32;
            record.as_ptr(),
            getRFCOMMChannelID: &mut channel as *mut u8
        ];
        r
    };
    if rc != 0 || channel == 0 {
        return Err(Error::Network(format!(
            "the published SPP record exposes no RFCOMM channel (rc={rc})"
        )));
    }

    tracing::info!(channel, "published SPP service record");
    Ok(PublishedService { record, channel })
}

/// Remove the record from the local SDP server.
pub fn unpublish(service: &PublishedService) {
    unsafe {
        let _: i32 = crate::msg_send_t![i32; service.record.as_ptr(), removeServiceRecord];
    }
}
