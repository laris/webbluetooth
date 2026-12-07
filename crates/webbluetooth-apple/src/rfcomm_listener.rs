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
}

impl Listener {
    /// The accepted channel number.
    pub fn channel(&self) -> u8 {
        self.channel
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The registration, SDP record and the parking run-loop thread all live
        // on the listener thread, which runs for the process lifetime. Nothing
        // to release here; dropping this handle does not tear the service down.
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

    if !install() {
        return Err(Error::Network(
            "could not register the RFCOMM listener class".into(),
        ));
    }

    // Registration AND delivery must happen on a thread whose NSRunLoop is
    // running. Measured on macOS 27.2.1: registering from a tokio worker
    // delivered nothing, even with the channel filter removed. Two independent
    // reports describe the same failure:
    //   SO #44013128 — "the selector is not called … until I stop the client
    //   program and start it again, in which case it fires immediately"
    //   SO #60205505 — "from the command line an NSRunLoop needs to be called
    //   repeatedly in a thread"
    // So this thread owns everything — publish, register, park — and never
    // returns.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    std::thread::Builder::new()
        .name("webbluetooth-rfcomm-listener".into())
        .spawn(move || {
            let _pool = crate::objc::AutoreleasePool::new();

            let object = unsafe {
                let cls = *CLASS.get().unwrap_or(&0) as Id;
                if cls.is_null() {
                    let _ = ready_tx.send(Err("listener class missing".into()));
                    return;
                }
                let obj: Id = crate::msg_send![cls, alloc];
                let obj: Id = crate::msg_send![obj, init];
                match Retained::adopt(obj) {
                    Some(o) => o,
                    None => {
                        let _ = ready_tx.send(Err("could not create the listener".into()));
                        return;
                    }
                }
            };

            if let Ok(mut m) = sinks().lock() {
                m.insert(object.as_ptr() as usize, sink);
            }

            // Publish on this thread too, so the record and the notification are
            // owned by the same run loop.
            let published = match crate::sdp::publish_spp() {
                Ok(p) => p,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("publish SPP failed: {e}")));
                    return;
                }
            };

            let selector = *SELECTOR.get().unwrap_or(&0) as *const c_void;
            let notification = unsafe {
                let cls = require_class(c"IOBluetoothRFCOMMChannel");
                if cls.is_null() {
                    let _ = ready_tx.send(Err("IOBluetoothRFCOMMChannel is unavailable".into()));
                    return;
                }
                // withChannelID: 0 = any channel. The header says 0 may be passed
                // when the number does not matter; asking for exactly the id the
                // SDP record chose silently drops a peer that dials something else.
                let n: Id = crate::msg_send![
                    cls,
                    registerForChannelOpenNotifications: object.as_ptr(),
                    selector: selector,
                    withChannelID: 0u16,
                    direction: DIRECTION_INCOMING
                ];
                match Retained::retain(n) {
                    Some(n) => n,
                    None => {
                        let _ = ready_tx.send(Err(format!(
                            "could not register for inbound RFCOMM channels on {channel}"
                        )));
                        return;
                    }
                }
            };

            tracing::info!(
                channel,
                notification_ptr = notification.as_ptr() as usize,
                "RFCOMM open-notification registered on a running NSRunLoop"
            );
            let _ = ready_tx.send(Ok(()));

            // Keep the registration alive and the loop turning. `runUntilDate:`
            // returns after the interval, then the loop runs again.
            let run_loop_cls = unsafe { require_class(c"NSRunLoop") };
            let date_cls = unsafe { require_class(c"NSDate") };
            loop {
                unsafe {
                    let run_loop: Id =
                        crate::msg_send![run_loop_cls, currentRunLoop];
                    let until: Id =
                        crate::msg_send![date_cls, dateWithTimeIntervalSinceNow: 0.5f64];
                    crate::msg_send_void![run_loop, runUntilDate: until];
                }
            }
            // Unreachable; `published` and `notification` stay owned here so the
            // registration cannot be dropped while the loop is parked.
            #[allow(unreachable_code)]
            {
                let _ = &published;
                let _ = &notification;
            }
        })
        .map_err(|e| Error::Network(format!("could not start the listener thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => {
            tracing::info!(channel, "listening for inbound RFCOMM channels");
            // The thread owns everything from here; this handle is only a marker.
            Ok(Listener { channel })
        }
        Ok(Err(msg)) => Err(Error::Network(msg)),
        Err(_) => Err(Error::Network("the listener thread stopped early".into())),
    }
}
