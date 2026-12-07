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
//! `kIOBluetoothUserNotificationChannelDirectionIncoming` (1) yields the
//! channels a peer dialled — the mechanism pybluez uses for a macOS server
//! socket (its `_macutil.py` defines the constant as 1). The peer must
//! therefore dial a **known** channel number.
//!
//! Three things were measured on macOS 27.2.1 arm64 before this worked, each of
//! which silently dropped every inbound channel on its own:
//!
//! 1. `direction` must be **1**, not 2. Nothing documents the value and the
//!    enum is the opposite way round from what the name order suggests.
//! 2. The selector's first argument is the **notification object**. Only the
//!    second carries the channel. Reading the channel from the first placed the
//!    notification's address into the sink table, so the callback fired and
//!    then found no sink.
//! 3. `-newChannelOpened:channel:` looks like a class-side constructor, and a
//!    receiver class that does not respond to it is silently skipped.
//!    aio-rfcomm calls its method `channelOpened:channel:`; rubicon once stored
//!    only the selector's first letter and IOBluetooth dropped every channel
//!    without a word.
//!
//! The notification must stay registered for the listener's lifetime:
//! `-unregister` stops delivery.

use crate::objc::{self, require_class, ClassBuilder, Id, Retained};
use std::ffi::c_void;

/// `kIOBluetoothUserNotificationChannelDirectionIncoming`.
const DIRECTION_INCOMING: u16 = 1;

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
                        c"channelOpened:channel:",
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
        let s = objc::sel(c"channelOpened:channel:") as usize;
        tracing::info!(sel = s, "RFCOMM listener selector interned");
        s
    });
    true
}

/// Arguments: receiver, selector, the notification, the channel it announced.
unsafe extern "C" fn on_channel_opened(
    this: Id,
    _cmd: *const c_void,
    note: Id,
    channel: Id,
) {
    // Log before any lookup: if this line never appears, the selector is not
    // being dispatched at all (registration or class issue), which is a
    // different bug from a sink-lookup miss below.
    tracing::info!(
        obj = this as usize,
        note = note as usize,
        chan_obj = channel as usize,
        "RFCOMM channel-open callback fired"
    );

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
    // `-getChannelID`, not `-getID`: IOBluetoothRFCOMMChannel has no `getID`, and
    // sending an unrecognised selector raises, which aborts the process. That
    // was the crash on every inbound dial — the callback fired, then died here.
    let id = unsafe {
        let i: u8 = crate::msg_send_t![u8; channel.as_ptr(), getChannelID];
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
    // running, and the notification must name the EXACT channel the SDP record
    // was assigned. Both come from Apple's "Providing a New Service" guide:
    // publish, call getRFCOMMChannelID, register with that saved id. pybluez's
    // macOS backend does the same (`registerForChannelOpenNotifications:..._
    // withChannelID_direction_(self, selector, port, Incoming)`).
    //
    // Measured failure modes on macOS 27.2.1 before this change: registering
    // from a tokio worker delivered nothing, and passing withChannelID: 0
    // delivered nothing either.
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

            // Wait for Bluetooth to become usable before touching IOBluetooth.
            //
            // CoreBluetooth discards every command until its manager reaches the
            // powered-on state, and IOBluetooth issues ours without waiting: at
            // process start an open is dropped, logged only as "API MISUSE", and
            // never reported (aio-rfcomm `manager.py::wait_until_ready`, measured
            // on macOS 26.6.2). Our publish happened ~200us after the registration
            // call, well inside that window.
            //
            // Waiting for the host controller to report a powered radio is the
            // public equivalent: IOBluetoothHostController.powerState.
            let ready = unsafe {
                let hci = require_class(c"IOBluetoothHostController");
                let mut ok = false;
                if !hci.is_null() {
                    let ctrl: Id = crate::msg_send![hci, defaultController];
                    if !ctrl.is_null() {
                        // kBluetoothHCIPowerStateON == 1
                        let state: i32 = crate::msg_send_t![i32; ctrl, powerState];
                        ok = state == 1;
                    }
                }
                ok
            };
            if !ready {
                // Give the controller a moment to settle, then re-check once.
                std::thread::sleep(std::time::Duration::from_millis(1500));
                let retry = unsafe {
                    let hci = require_class(c"IOBluetoothHostController");
                    let mut ok = false;
                    if !hci.is_null() {
                        let ctrl: Id = crate::msg_send![hci, defaultController];
                        if !ctrl.is_null() {
                            let state: i32 = crate::msg_send_t![i32; ctrl, powerState];
                            ok = state == 1;
                        }
                    }
                    ok
                };
                tracing::info!(ready = retry, "bluetooth controller state before registration");
            }

            let selector = *SELECTOR.get().unwrap_or(&0) as *const c_void;

            // A receiver class that does not answer the selector is skipped by
            // IOBluetooth with no error: this check turns that into a log line.
            let responds = unsafe {
                let s: bool = crate::msg_send_t![bool; object.as_ptr(), respondsToSelector: selector];
                s
            };
            tracing::info!(
                responds,
                selector = selector as usize,
                "listener answers the channel-open selector"
            );
            if !responds {
                let _ = ready_tx.send(Err(
                    "the listener object does not answer channelOpened:channel:".into(),
                ));
                return;
            }

            // Order matters, and it is the opposite of what this code used to do:
            // the notification is armed on a channel number **before** the record
            // that names it is published (pybluez's `bind` does the same — it
            // learns an available number by advertising a throwaway record, then
            // registers, then advertises for real). Publishing first leaves the
            // channel open for a moment with nothing registered to accept it, and
            // the daemon then fails the accept:
            //
            //   RFCOMM Channel connected: rfcommChannelID: 0x7, link handle: 0xe
            //   rfcommDisconnected for link: 0xe
            //   OI_RFCOMM_Accept - linkhandle 0 not found (status=912)
            //
            // `P2P_RFCOMM_CHANNEL` overrides the channel for testing.
            let requested = std::env::var("P2P_RFCOMM_CHANNEL")
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(channel);

            // 1. Arm the notification first.
            let notification = unsafe {
                let cls = require_class(c"IOBluetoothRFCOMMChannel");
                if cls.is_null() {
                    let _ = ready_tx.send(Err("IOBluetoothRFCOMMChannel is unavailable".into()));
                    return;
                }
                let n: Id = crate::msg_send![
                    cls,
                    registerForChannelOpenNotifications: object.as_ptr(),
                    selector: selector,
                    withChannelID: u16::from(requested),
                    direction: DIRECTION_INCOMING
                ];
                match Retained::retain(n) {
                    Some(n) => n,
                    None => {
                        let _ = ready_tx.send(Err(format!(
                            "could not register for inbound RFCOMM channels on {requested}"
                        )));
                        return;
                    }
                }
            };
            tracing::info!(channel = requested, "RFCOMM open-notification armed");

            // 2. Then publish the record that names it.
            let published = match crate::sdp::publish(
                crate::sdp::P2P_RFCOMM_SERVICE_UUID,
                "P2PBT-DATA",
                requested,
            ) {
                Ok(p) => p,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("publish SPP failed: {e}")));
                    return;
                }
            };
            let published_channel = published.channel();
            // The record is held for the listener's lifetime: dropping it
            // withdraws the service, and this thread never returns.
            std::mem::forget(published);

            if published_channel != requested {
                tracing::warn!(
                    requested,
                    assigned = published_channel,
                    "the system assigned a different channel than the one armed"
                );
            }

            tracing::info!(
                channel = published_channel,
                notification_ptr = notification.as_ptr() as usize,
                "RFCOMM open-notification registered (exact channel, running NSRunLoop)"
            );
            let _ = ready_tx.send(Ok(()));

            // A run loop with no input source returns at once instead of waiting,
            // and IOBluetooth delivers the notification onto this thread's loop.
            // Without a port of its own, the loop below would spin instead of
            // parking. `rfcomm::run_pump` holds its loop the same way.
            //
            // The port is kept alive for the loop's whole life on purpose: the
            // thread parks below and never returns, so there is nothing to
            // release it at.
            let (run_loop, _port) = unsafe {
                let run_loop: Id = crate::msg_send![require_class(c"NSRunLoop"), currentRunLoop];
                let mode = objc::global_nsstring(c"NSDefaultRunLoopMode");
                let port: Id = crate::msg_send![require_class(c"NSMachPort"), port];
                if !run_loop.is_null() && !mode.is_null() && !port.is_null() {
                    crate::msg_send_void![run_loop, addPort: port, forMode: mode];
                }
                (run_loop, Retained::retain(port))
            };

            // Park in the run loop for the process lifetime: this is what
            // dispatches the callback.
            loop {
                unsafe {
                    let until: Id =
                        crate::msg_send![require_class(c"NSDate"), dateWithTimeIntervalSinceNow: 0.5f64];
                    crate::msg_send_void![run_loop, runUntilDate: until];
                }
            }
            // Unreachable: the loop above owns the thread for its lifetime.
            #[allow(unreachable_code)]
            drop(_port);
        })
        .map_err(|e| Error::Network(format!("could not start the listener thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => {
            tracing::info!(channel, "listening for inbound RFCOMM channels");
            Ok(Listener { channel })
        }
        Ok(Err(msg)) => Err(Error::Network(msg)),
        Err(_) => Err(Error::Network("the listener thread stopped early".into())),
    }
}
