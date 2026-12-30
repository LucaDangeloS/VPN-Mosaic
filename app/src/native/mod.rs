//! Native Windows backend (Wintun adapter, Fortinet TLS/PPP transport in Rust) and the helper
//! service that starts elevated session halves without a UAC prompt.

pub mod broker;
pub mod engine;
pub mod gateway;
pub mod netcfg;
pub mod pipe;
pub mod ppp;
pub mod wintun;

/// Runs a non-UI mode of the executable when the arguments ask for one; None starts the app.
pub fn run_mode(arguments: &[String]) -> Option<i32> {
    match arguments.get(1).map(String::as_str) {
        Some("--native-session" | "--openvpn-session") => Some(engine::run(
            arguments.get(2).map(String::as_str).unwrap_or_default(), arguments[1] == "--openvpn-session")),
        Some("--broker") => Some(broker::dispatch()),
        Some("--install-broker") => Some(broker::install()),
        Some("--remove-broker") => Some(broker::remove()),
        _ => None,
    }
}
