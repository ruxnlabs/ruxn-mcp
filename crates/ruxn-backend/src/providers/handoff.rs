//! The link a person is handed to watch or take over a target with remoteman, and what whoever
//! hands it over must tell them. The link is to the address a device on the network reaches, not
//! this PC's own loopback one, and carries the host's fingerprint when it is known, so the device
//! can tell it reached the same host. It lets no device in by itself: a device the host has not
//! paired with is refused until a person opens pairing and accepts it on the host, which nothing
//! here can do for them.

use ruxn_api::{StreamMode, StreamTokenRequest, StreamTokenResponse};

use crate::providers::remoteman::RemotemanHost;
use crate::transport::DisplayEndpoint;

const PAIRING: &str = "Give the person this link to open in the remoteman app on their device. \
A device this machine has not paired with is refused: the person first opens pairing for the \
machine in Guesthouse (the machine's settings, Remote view) and accepts their device there, or \
you call pair_device, which gives them a page to accept it on. Only a person can accept.";
const THIS_PC_ONLY: &str = " The link's address is this PC's own, so it works only on this PC: \
no address on a network was found for it.";
const NO_FINGERPRINT: &str = " The host's fingerprint is not known here, so the person compares \
the one their device shows with the one Guesthouse shows.";
const WATCH: &str = " The link does not limit the device to watching: what it may do is what its \
pairing allows.";

pub fn hand_off(
    id: &str,
    name: String,
    mut ep: DisplayEndpoint,
    req: &StreamTokenRequest,
) -> StreamTokenResponse {
    let mut next = PAIRING.to_owned();
    match ep.lan_addr.take() {
        Some(address) => ep.addr = address,
        None if is_loopback(&ep.addr) => next.push_str(THIS_PC_ONLY),
        None => {}
    }
    if ep.fingerprint.as_deref().is_none_or(str::is_empty) {
        next.push_str(NO_FINGERPRINT);
    }
    if req.mode == StreamMode::Watch {
        next.push_str(WATCH);
    }
    let (fingerprint, relay_url) = (ep.fingerprint.clone(), ep.relay.clone());
    StreamTokenResponse {
        mode: req.mode,
        remoteman_uri: RemotemanHost::from_display_endpoint(id, name, ep).remoteman_uri(),
        fingerprint,
        relay_url,
        token: None,
        expires_at: None,
        next: Some(next),
    }
}

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr.starts_with("localhost") || addr.starts_with("[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(lan_addr: Option<&str>, fingerprint: Option<&str>) -> DisplayEndpoint {
        DisplayEndpoint {
            addr: "127.0.0.1:7795".into(),
            lan_addr: lan_addr.map(str::to_owned),
            fingerprint: fingerprint.map(str::to_owned),
            state_dir: None,
            placement: None,
            relay: None,
            relay_token: None,
            relay_tls: None,
            relay_tls_fp: None,
        }
    }

    #[test]
    fn the_link_is_to_the_address_a_device_on_the_network_reaches() {
        let req = StreamTokenRequest {
            mode: StreamMode::Control,
        };
        let said = hand_off(
            "vm",
            "vm".into(),
            endpoint(Some("192.168.1.5:7795"), Some("ab12")),
            &req,
        );
        assert_eq!(
            said.remoteman_uri,
            "remoteman://pair?v=0&name=vm&addr=192.168.1.5%3A7795&fp=ab12"
        );
        assert_eq!(said.fingerprint.as_deref(), Some("ab12"));
        assert_eq!(
            said.next.as_deref(),
            Some(PAIRING),
            "nothing more to warn of"
        );
    }

    #[test]
    fn a_link_that_only_works_here_or_cannot_be_checked_says_so() {
        let req = StreamTokenRequest {
            mode: StreamMode::Watch,
        };
        let said = hand_off("vm", "vm".into(), endpoint(None, None), &req);
        assert!(said.remoteman_uri.contains("addr=127.0.0.1%3A7795"));
        let next = said.next.unwrap();
        for part in [PAIRING, THIS_PC_ONLY, NO_FINGERPRINT, WATCH] {
            assert!(next.contains(part), "{part}");
        }
    }
}
