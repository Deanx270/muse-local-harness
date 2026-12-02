use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Resolve the configured `agent_host_alias` (e.g. `musebridge.local`) on startup.
/// If it does not resolve to `127.0.0.1`, returns a clear human-readable warning string
/// (never crashing the daemon) instructing the user to run `setup-hosts.ps1` or edit
/// `C:\Windows\System32\drivers\etc\hosts`.
pub fn check_agent_host_dns(hostname: &str, port: u16) -> Option<String> {
    let target = format!("{hostname}:{port}");
    let resolved = target
        .to_socket_addrs()
        .ok()
        .into_iter()
        .flatten()
        .any(|addr| addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST));

    if resolved {
        None
    } else {
        Some(format!(
            "WARNING: Agent hostname '{hostname}' does not currently resolve to 127.0.0.1. \
             Muse's Chromium extension rejects direct 127.0.0.1/localhost URLs, so '{hostname}' \
             must be mapped to 127.0.0.1. Run `.\\setup-hosts.ps1` as Administrator or add \
             `127.0.0.1 {hostname}` to C:\\Windows\\System32\\drivers\\etc\\hosts."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unresolvable_hostname_returns_warning_without_panicking() {
        let warning = check_agent_host_dns("definitely-not-configured-muse.invalid", 18790);
        assert!(warning.is_some());
        let msg = warning.unwrap();
        assert!(msg.contains("127.0.0.1"));
        assert!(msg.contains("setup-hosts.ps1"));
    }
}
