//! orca-bridge: keeps a cloud assistant (Claude Duet) informed about local Orca work.
//!
//! This library holds everything the network-facing server may do: read state,
//! search redacted history, and *record* proposals. The code that turns an
//! approved proposal into an action lives only in the `orca-bridge-ctl` binary.

pub mod config;
pub mod history;
pub mod queue;
pub mod redact;
pub mod relay;
pub mod server;
pub mod state;
pub mod store;
