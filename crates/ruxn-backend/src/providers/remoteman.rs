//! Remoteman paired-host discovery provider (standalone, works without Guesthouse).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ruxn_api::{Target, TargetKind, TargetState};
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct RemotemanHost {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub os: Option<String>,
    pub fingerprint: Option<String>,
    pub placement: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub relay: Option<String>,
    pub relay_token: Option<String>,
    pub relay_tls: Option<String>,
    pub relay_tls_fp: Option<String>,
}

impl RemotemanHost {
    pub fn to_display_endpoint(&self) -> crate::transport::DisplayEndpoint {
        crate::transport::DisplayEndpoint {
            addr: self.addr.clone(),
            lan_addr: None,
            fingerprint: self.fingerprint.clone(),
            state_dir: self.state_dir.clone(),
            placement: self.placement.clone(),
            relay: self.relay.clone(),
            relay_token: self.relay_token.clone(),
            relay_tls: self.relay_tls.clone(),
            relay_tls_fp: self.relay_tls_fp.clone(),
        }
    }

    pub fn from_display_endpoint(
        id: &str,
        name: String,
        ep: crate::transport::DisplayEndpoint,
    ) -> Self {
        Self {
            id: id.to_owned(),
            name,
            addr: ep.addr,
            os: None,
            fingerprint: ep.fingerprint,
            placement: ep.placement,
            state_dir: ep.state_dir,
            relay: ep.relay,
            relay_token: None,
            relay_tls: ep.relay_tls,
            relay_tls_fp: ep.relay_tls_fp,
        }
    }

    pub fn to_target(&self) -> Target {
        Target {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: TargetKind::Host,
            state: TargetState::Online,
            os: self.os.clone(),
            display: None,
            capabilities: vec![
                "observe".into(),
                "input".into(),
                "resize".into(),
                "clipboard".into(),
                "stream_token".into(),
            ],
            mcp_folders: Vec::new(),
            gpu_share: None,
        }
    }

    pub fn remoteman_uri(&self) -> String {
        let name = url_encode(&self.name);
        let addr = url_encode(&self.addr);
        let mut uri = match &self.fingerprint {
            Some(fp) if !fp.is_empty() => {
                let fp = url_encode(fp);
                format!("remoteman://pair?v=0&name={name}&addr={addr}&fp={fp}")
            }
            _ => format!("remoteman://pair?v=0&name={name}&addr={addr}"),
        };
        if let Some(relay) = &self.relay
            && !relay.is_empty()
        {
            uri.push_str("&relay=");
            uri.push_str(&url_encode(relay));
        }
        uri
    }
}

#[derive(Debug, Clone)]
pub struct RemotemanProvider {
    pub state_dir: PathBuf,
    pub hosts_json: PathBuf,
}

impl RemotemanProvider {
    pub fn discover() -> Self {
        Self {
            state_dir: default_remoteman_state_dir(),
            hosts_json: default_hosts_json_path(),
        }
    }

    pub fn with_paths(state_dir: PathBuf, hosts_json: PathBuf) -> Self {
        Self {
            state_dir,
            hosts_json,
        }
    }

    pub fn list_hosts(&self) -> Vec<RemotemanHost> {
        let mut by_addr: BTreeMap<String, RemotemanHost> = BTreeMap::new();
        for host in self.read_apple_computers() {
            by_addr.insert(host.addr.clone(), host);
        }
        for host in self.read_linux_computers() {
            by_addr.entry(host.addr.clone()).or_insert(host);
        }
        for host in self.read_hosts_json() {
            by_addr.insert(host.addr.clone(), host);
        }
        dedupe_ids(by_addr.into_values().collect())
    }

    fn read_apple_computers(&self) -> Vec<RemotemanHost> {
        #[derive(Deserialize)]
        struct AppleComputer {
            name: String,
            address: String,
            #[serde(default)]
            os: String,
            #[serde(default)]
            fingerprint: String,
            #[serde(default)]
            placement: String,
        }
        let path = self.state_dir.join("computers.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let Ok(items) = serde_json::from_str::<Vec<AppleComputer>>(&raw) else {
            return Vec::new();
        };
        items
            .into_iter()
            .filter(|c| !c.address.is_empty())
            .map(|c| {
                let fp = if c.fingerprint.is_empty() {
                    self.read_host_key_file(&c.address)
                } else {
                    Some(c.fingerprint)
                };
                RemotemanHost {
                    id: slug_id(&c.name, &c.address),
                    name: if c.name.is_empty() {
                        c.address.clone()
                    } else {
                        c.name
                    },
                    addr: c.address,
                    os: (!c.os.is_empty()).then_some(c.os),
                    fingerprint: fp,
                    placement: (!c.placement.is_empty()).then_some(c.placement),
                    state_dir: Some(self.state_dir.clone()),
                    relay: None,
                    relay_token: None,
                    relay_tls: None,
                    relay_tls_fp: None,
                }
            })
            .collect()
    }

    fn read_linux_computers(&self) -> Vec<RemotemanHost> {
        let path = self.state_dir.join("viewer-computers");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut cur: Option<RemotemanHost> = None;
        for line in raw.lines() {
            let line = line.trim();
            if line == "[computer]" {
                if let Some(h) = cur.take()
                    && !h.addr.is_empty()
                {
                    out.push(h);
                }
                cur = Some(RemotemanHost {
                    id: String::new(),
                    name: String::new(),
                    addr: String::new(),
                    os: None,
                    fingerprint: None,
                    placement: None,
                    state_dir: Some(self.state_dir.clone()),
                    relay: None,
                    relay_token: None,
                    relay_tls: None,
                    relay_tls_fp: None,
                });
                continue;
            }
            let (Some(h), Some((k, v))) = (cur.as_mut(), line.split_once('=')) else {
                continue;
            };
            match k {
                "name" => h.name = v.to_owned(),
                "address" => {
                    h.addr = v.to_owned();
                    h.fingerprint = self.read_host_key_file(v);
                }
                "os" if !v.is_empty() => h.os = Some(v.to_owned()),
                "placement" if !v.is_empty() => h.placement = Some(v.to_owned()),
                _ => {}
            }
        }
        if let Some(h) = cur
            && !h.addr.is_empty()
        {
            out.push(h);
        }
        for h in &mut out {
            if h.name.is_empty() {
                h.name = h.addr.clone();
            }
            h.id = slug_id(&h.name, &h.addr);
        }
        out
    }

    fn read_hosts_json(&self) -> Vec<RemotemanHost> {
        #[derive(Deserialize)]
        struct HostEntry {
            #[serde(default)]
            id: Option<String>,
            #[serde(default)]
            name: Option<String>,
            addr: String,
            #[serde(default)]
            fingerprint: Option<String>,
            #[serde(default)]
            os: Option<String>,
            #[serde(default)]
            placement: Option<String>,
            #[serde(default)]
            relay: Option<String>,
            #[serde(default)]
            relay_token: Option<String>,
            #[serde(default)]
            relay_tls: Option<String>,
            #[serde(default)]
            relay_tls_fp: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum HostsDoc {
            List(Vec<HostEntry>),
            Wrapped { hosts: Vec<HostEntry> },
        }
        let Ok(raw) = std::fs::read_to_string(&self.hosts_json) else {
            return Vec::new();
        };
        let Ok(doc) = serde_json::from_str::<HostsDoc>(&raw) else {
            return Vec::new();
        };
        let entries = match doc {
            HostsDoc::List(v) => v,
            HostsDoc::Wrapped { hosts } => hosts,
        };
        entries
            .into_iter()
            .filter(|e| !e.addr.is_empty())
            .map(|e| {
                let name = e.name.unwrap_or_else(|| e.addr.clone());
                let id = e.id.unwrap_or_else(|| slug_id(&name, &e.addr));
                let fp = e.fingerprint.or_else(|| self.read_host_key_file(&e.addr));
                RemotemanHost {
                    id,
                    name,
                    addr: e.addr,
                    os: e.os,
                    fingerprint: fp,
                    placement: e.placement,
                    state_dir: Some(self.state_dir.clone()),
                    relay: e.relay.filter(|s| !s.trim().is_empty()),
                    relay_token: e.relay_token.filter(|s| !s.trim().is_empty()),
                    relay_tls: e.relay_tls.filter(|s| !s.trim().is_empty()),
                    relay_tls_fp: e.relay_tls_fp.filter(|s| !s.trim().is_empty()),
                }
            })
            .collect()
    }

    fn read_host_key_file(&self, addr: &str) -> Option<String> {
        let key_path = self
            .state_dir
            .join("client/hosts")
            .join(addr.replace([':', '/'], "_"));
        std::fs::read_to_string(key_path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
}

fn dedupe_ids(mut hosts: Vec<RemotemanHost>) -> Vec<RemotemanHost> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for h in &mut hosts {
        let count = seen.entry(h.id.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            h.id = format!("{}-{}", h.id, *count);
        }
    }
    hosts
}

fn slug_id(name: &str, addr: &str) -> String {
    let src = if name.is_empty() { addr } else { name };
    let mut out = String::with_capacity(src.len());
    let mut last_dash = false;
    for ch in src.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        format!("host-{}", addr.replace([':', '/'], "-"))
    } else {
        trimmed
    }
}

pub fn default_remoteman_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("REMOTEMAN_STATE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "macos")]
    {
        home_dir().join("Library/Application Support/remoteman")
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_default()
            .join("remoteman")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            PathBuf::from(xdg).join("remoteman")
        } else {
            home_dir().join(".local/state/remoteman")
        }
    }
}

pub fn default_hosts_json_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("ruxn-mcp/hosts.json")
    } else {
        home_dir().join(".config/ruxn-mcp/hosts.json")
    }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default()
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Computes SHA-256 hex fingerprint of a DER certificate file without reading any key file.
pub fn cert_der_fingerprint(cert_path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(cert_path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remoteman_uri_url_encodes_fingerprint() {
        let host = RemotemanHost {
            id: "vm".into(),
            name: "lab-win".into(),
            addr: "192.168.1.20:7792".into(),
            os: None,
            fingerprint: Some("ab12&extra=1".into()),
            placement: None,
            state_dir: None,
            relay: None,
            relay_token: None,
            relay_tls: None,
            relay_tls_fp: None,
        };
        let uri = host.remoteman_uri();
        assert_eq!(
            uri,
            "remoteman://pair?v=0&name=lab-win&addr=192.168.1.20%3A7792&fp=ab12%26extra%3D1"
        );
    }
}
