//! Inbound RFCOMM channel acceptance on macOS.
//!
//! IOBluetooth has no "publish this service" call, so no SDP record exists for a
//! peer to discover a channel number from. What it does offer is a user
//! notification fired whenever a channel opens:
//!
//! ```text
//! + (IOBluetoothUserNotification *)registerForChannelOpenNotifications:
//!     (id)object selector:(SEL)sel
//!     withChannelID:(BluetoothRFCOMMChannelID)channelID
//!     direction:(IOBluetoothUserNotificationChannelDirection)direction
//! ```
//!
//! `kIOBluetoothUserNotificationChannelDirectionIncoming` (2) yields the
//! channels a peer dialled — the mechanism pybluez uses for a macOS server
//! socket. The peer must therefore dial a **known** channel number.
//!
//! The notification must stay registered for the listener's lifetime:
//! `-unregister` stops delivery.

use crate::objc::{self, require_class, ClassBuilder, Id, Retained};
use std::ffi::c_void;

/// `kIOBluetoothUserNotificationChannelDirectionIncoming`.
const DIRECTION_INCOMING: u16 = 2;

static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static SELECTOR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// An inbound channel handed over by the notification callback.
pub struct InboundChannel {
    /// The open `IOBluetoothRFCOMMChannel`, retained.
    pub channel: Retained,
    /// The dialling peer's address, when IOBluetooth reports one.
    pub peer: String,
}

type Sink = std::sync::mpsc::Sender<InboundChannel>;

static SINKS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<usize, Sink>>> =
    std::sync::OnceLock::new();

fn sinks() -> &'static std::sync::Mutex<std::collections::HashMap<usize, Sink>> {
    SINKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Register the receiver class and intern its selector, once per process.
pub fn install() -> bool {
    let class = *CLASS.get_or_init(|| {
        for attempt in 0..64u32 {
            let name = if attempt == 0 {
                c"WBRustRFCOMMListener".to_owned()
            } else {
                std::ffi::CString::new(format!("WBRustRFCOMMListener{attempt}")).expect("class name")
            };
            let Some(builder) = (unsafe { ClassBuilder::new(c"NSObject", &name) }) else {
                continue;
            };
            // SAFETY: the selector receives two objects (notification, channel),
            // so the encoding is `v@:@@`.
            return unsafe {
                builder
                    .method(
                        c"newChannelOpened:channel:",
                        on_channel_opened as *const c_void,
                        c"v@:@@",
                    )
                    // Declared for completeness: NSObject-conforming receivers are
                    // what the notification API expects, and a class that names the
                    // protocol is never a worse dispatch target than one that does not.
                    .conforms(c"NSObject")
                    .register()
            } as usize;
        }
        0
    });
    if class == 0 {
        return false;
    }
    let _ = SELECTOR.get_or_init(|| {
        let s = objc::sel(c"newChannelOpened:channel:") as usize;
        tracing::info!(sel = s, "RFCOMM listener selector interned");
        s
    });
    true
}

unsafe extern "C" fn on_channel_opened(this: Id, _cmd: *const c_void, _note: Id, channel: Id) {
    // Log before any lookup: if this line never appears, the selector is not
    // being dispatched at all (registration or class issue), which is a
    // different bug from a sink-lookup miss below.
    tracing::info!(obj = this as usize, chan_obj = channel as usize, "RFCOMM channel-open callback fired");

    let key = this as usize;
    let sink = sinks().lock().ok().and_then(|m| m.get(&key).cloned());
    let Some(sink) = sink else {
        let known: Vec<usize> = sinks().lock().map(|m| m.keys().copied().collect()).unwrap_or_default();
        tracing::warn!(obj = key, ?known, "channel-open callback has no registered sink");
        return;
    };
    let Some(channel) = (unsafe { Retained::retain(channel) }) else {
        return;
    };
    let peer = unsafe {
        let dev: Id = crate::msg_send![channel.as_ptr(), getDevice];
        if dev.is_null() {
            String::new()
        } else {
            Retained::retain(dev)
                .and_then(|d| {
                    let s: Id = crate::msg_send![d.as_ptr(), getAddressString];
                    objc::to_string(s)
                })
                .unwrap_or_default()
        }
    };
    let id = unsafe {
        let i: u8 = crate::msg_send_t![u8; channel.as_ptr(), getID];
        i
    };
    let incoming = unsafe {
        let b: bool = crate::msg_send_t![bool; channel.as_ptr(), isIncoming];
        b
    };
    tracing::info!(%peer, channel = id, incoming, "inbound RFCOMM channel notification");
    let _ = sink.send(InboundChannel { channel, peer });
}

/// A live registration for one channel number. Dropping it unregisters and
/// removes the published service.
pub struct Listener {
    channel: u8,
    object: Option<Retained>,
    notification: Option<Retained>,
    published: Option<crate::sdp::PublishedService>,
}

impl Listener {
    /// The accepted channel number.
    pub fn channel(&self) -> u8 {
        self.channel
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(obj) = &self.object {
            if let Ok(mut m) = sinks().lock() {
                m.remove(&(obj.as_ptr() as usize));
            }
        }
        if let Some(n) = &self.notification {
            unsafe { crate::msg_send_void![n.as_ptr(), unregister] };
        }
        if let Some(p) = &self.published {
            crate::sdp::unpublish(p);
        }
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RfcommListener")
            .field("channel", &self.channel)
            .finish()
    }
}

/// Register for inbound channels on `channel`.
///
/// IOBluetooth delivers Classic events on the **main** thread's run loop (see
/// [`crate::run_with_main_run_loop`]), so registration must happen there too;
/// registering from a worker binds the notification to a loop nobody turns and
/// the callback silently never fires.
///
/// The caller is responsible for calling this on the main thread's run loop;
/// accepted channels arrive on `sink`.
pub fn listen(
    channel: u8,
    sink: std::sync::mpsc::Sender<InboundChannel>,
) -> webbluetooth_core::Result<Listener> {
    use webbluetooth_core::Error;

    if !(1..=30).contains(&channel) {
        return Err(Error::InvalidModification(
            "RFCOMM channel must be between 1 and 30".into(),
        ));
    }

    // Publish the SDP record FIRST. Registering a notification alone only
    // observes channels; without a published service macOS accepts the RFCOMM
    // link and then has no local port to deliver on. The system assigns the
    // channel from the record, so `channel` here is only a wish.
    let published = crate::sdp::publish_spp()?;
    let channel = published.channel();

    if !install() {
        return Err(Error::Network(
            "could not register the RFCOMM listener class".into(),
        ));
    }

    let object = unsafe {
        let cls = *CLASS.get().unwrap_or(&0) as Id;
        let obj: Id = crate::msg_send![cls, alloc];
        let obj: Id = crate::msg_send![obj, init];
        Retained::adopt(obj)
            .ok_or_else(|| Error::Network("could not create the listener".into()))?
    };

    sinks()
        .lock()
        .map_err(|_| Error::Network("listener registry poisoned".into()))?
        .insert(object.as_ptr() as usize, sink);

    let selector = *SELECTOR.get().unwrap_or(&0) as *const c_void;
    let notification = unsafe {
        let cls = require_class(c"IOBluetoothRFCOMMChannel");
        if cls.is_null() {
            return Err(Error::Network("IOBluetoothRFCOMMChannel is unavailable".into()));
        }
        let n: Id = crate::msg_send![
            cls,
            registerForChannelOpenNotifications: object.as_ptr(),
            selector: selector,
            // 0 = any channel. The SDP record fixes the channel the peer should
            // dial, but asking for that exact ID means a peer that dials a
            // different (or BlueZ-assigned) channel is silently ignored, and the
            // callback never fires. Watching every incoming channel and checking
            // `isIncoming` in the callback is what the header's own guidance
            // describes ("withChannelID: 0 may be passed in" when the number
            // does not matter).
            withChannelID: 0u16,
            direction: DIRECTION_INCOMING
        ];
        match Retained::retain(n) {
            Some(n) => {
                tracing::info!(
                    channel,
                    notification_ptr = n.as_ptr() as usize,
                    "RFCOMM open-notification registered"
                );
                n
            }
            None => {
                return Err(Error::Network(format!(
                    "could not register for inbound RFCOMM channels on {channel}"
                )))
            }
        }
    };

    tracing::info!(channel, "listening for inbound RFCOMM channels");
    Ok(Listener {
        channel,
        object: Some(object),
        notification: Some(notification),
        published: Some(published),
    })
}
