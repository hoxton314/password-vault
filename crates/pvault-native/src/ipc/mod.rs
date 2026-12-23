//! The daemon protocol: how `pvault`, `pvault-desktop` (and later the native-messaging host) talk to
//! `pvault-daemon`.
//!
//! # Transport and auth
//!
//! A unix stream socket, `$XDG_RUNTIME_DIR/pvault/daemon.sock` (the directory is 0700, the socket
//! 0600). Both ends check `SO_PEERCRED`: the daemon serves only peers with its own uid, and a client
//! talks only to a daemon with its own uid.
//!
//! A uid check doesn't tell the owner's app from any other same-uid process (a script, an AI agent),
//! and [`ClientKind`] is only what the client says it is. So the daemon trusts a **factor**, not a
//! connection (TM-R40): the connection that unlocked with the master password or the PIN is the
//! *owner connection* until the vault locks or that connection closes. Every other connection needs a
//! YubiKey touch per secret it gets ([`PromptKind::ApproveRelease`]), and changes that weaken locking
//! need the master password typed again ([`PromptKind::ConfirmMasterPassword`]). Prompts go only to
//! the owner connection or to the connection whose request raised them. A connection that sends
//! nothing for [`server::IDLE_TIMEOUT`] while none of its requests runs is closed; the daemon serves
//! at most 64 connections at once (`pvault-daemon`'s `listen.rs`).
//!
//! # Framing
//!
//! Every message is one frame: a 4-byte big-endian payload length, then the payload. A payload is
//! 1 byte to [`MAX_FRAME_BYTES`]; anything else ends the connection. Payloads are **CBOR** (ciborium,
//! already the data model's encoding): secrets travel as byte strings without base64 round trips, the
//! decoder reads every byte or text string into one wiped scratch buffer (no growing heap copies), and
//! it keeps the core's dependency set. JSON would have been easier to eyeball, but the native-messaging
//! host converts at its own edge anyway.
//!
//! # Versioning
//!
//! The first frame each way is the handshake: [`ClientMsg::Hello`] with the client's
//! [`PROTOCOL_VERSION`], then [`ServerMsg::Welcome`] (same version) or [`ServerMsg::Goodbye`] with
//! [`ErrorCode::VersionMismatch`] and the connection closes. Within one protocol version only additive
//! changes are allowed: new [`Request`], [`Reply`] or [`Event`] variants (an old daemon answers an
//! unknown request with [`ErrorCode::Unsupported`]; an old client skips an unknown event), new
//! enum values with an `Unknown`/`Other` fallback, and new struct fields with a default. Anything
//! else bumps [`PROTOCOL_VERSION`].
//!
//! # Messages
//!
//! After the handshake the client sends [`ClientMsg::Request`]s, each with an id; the daemon answers
//! each with a [`ServerMsg::Response`] carrying the same id, in any order (requests run concurrently).
//! The daemon also pushes [`ServerMsg::Event`]s (state changes, prompts the UI must answer) to every
//! connection. Secrets cross only when the user typed them or asked for them, always in
//! [`SecretField`], which is wiped on drop and never printed by `Debug`. Events never carry secrets.
//!
//! # The paired browser extension (D65)
//!
//! `pvault-nm-host` relays the extension's native-messaging protocol v2 as
//! [`Request::NmMessage`] (JSON in, JSON out, both in [`SecretField`]); the daemon authenticates
//! the extension end to end, so the paired state is per connection, not a [`ClientKind`]. The
//! owner pairs it in [`PromptKind::PairBrowser`] (types the code, touches a key, then types the
//! second code the prompt shows into the browser: pairing v2.2) and manages
//! the list with [`Request::ListPairedBrowsers`] / [`Request::RemovePairedBrowser`] (and sees
//! the daemon-wide pairing cool-down with [`Request::PairingCooldown`]);
//! [`Event::PairedBrowsersChanged`] says when to ask again. A UI that can't render
//! `PairBrowser` skips it and the pairing times out (refused).

mod authenticator;
mod client;
mod frame;
pub mod item_view;
mod keyless;
mod paste;
pub mod prompt_ui;
mod proto;
mod rotation;
mod secret;
pub mod server;
mod sync_status;
pub mod text;

pub use client::{AutostartState, ClientError, IpcClient};
pub use frame::{
    FrameError, MAX_FRAME_BYTES, decode, encode, peek_request_id, peek_response_id, read_frame,
    write_frame,
};
pub use keyless::*;
pub use proto::*;
pub use secret::SecretField;

/// The protocol version this build speaks.
pub const PROTOCOL_VERSION: u16 = 1;
