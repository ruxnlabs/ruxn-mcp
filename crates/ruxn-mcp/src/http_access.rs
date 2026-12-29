//! Who may use the HTTP transport: whoever has the key, and no web page that got here by a name.
//!
//! Other users of this computer reach a loopback port as well as its owner does, so every call
//! carries a key. A browser can be led to a loopback port by a name that points there, so on a
//! loopback address only loopback names are answered.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Context, bail};
use axum::extract::{Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

pub const KEY_ENV: &str = "RUXN_MCP_HTTP_KEY";
const SHORTEST_KEY: usize = 16;
const LONGEST_KEY: usize = 1024;

/// The key every call must carry. Only its digest is kept, so nothing can print it.
#[derive(Clone)]
pub struct HttpKey([u8; 32]);

impl HttpKey {
    pub fn new(key: &str) -> anyhow::Result<Self> {
        let key = key.trim();
        if !(SHORTEST_KEY..=LONGEST_KEY).contains(&key.len())
            || !key.bytes().all(|b| b.is_ascii_graphic())
        {
            bail!(
                "the key must be {SHORTEST_KEY} to {LONGEST_KEY} printable ASCII characters with no space in it"
            );
        }
        Ok(Self(Sha256::digest(key).into()))
    }

    /// The key from the environment or from a file, of which there must be exactly one. It is never
    /// taken from the command line, which every user of the computer can read.
    pub fn find(from_env: Option<String>, file: Option<&Path>) -> anyhow::Result<Self> {
        match (from_env.filter(|key| !key.trim().is_empty()), file) {
            (Some(_), Some(_)) => {
                bail!("the key is given twice: use either {KEY_ENV} or --http-key-file")
            }
            (Some(key), None) => Self::new(&key).with_context(|| KEY_ENV.to_owned()),
            (None, Some(file)) => {
                Self::read(file).with_context(|| format!("key file {}", file.display()))
            }
            (None, None) => bail!(
                "the HTTP transport needs a key. Make one with `(umask 077; openssl rand -hex 32 > \
                 KEYFILE)` and pass --http-key-file KEYFILE, or set {KEY_ENV}"
            ),
        }
    }

    fn read(path: &Path) -> anyhow::Result<Self> {
        let mut file = File::open(path)?;
        check_private(&file)?;
        let mut key = String::new();
        // One more than fits, so that a longer file is refused and not cut.
        file.by_ref()
            .take(LONGEST_KEY as u64 + 3)
            .read_to_string(&mut key)?;
        Self::new(&key)
    }

    /// Takes the same time wherever `given` differs: digests are compared, and all of each.
    fn is(&self, given: &str) -> bool {
        let given: [u8; 32] = Sha256::digest(given).into();
        let differing = self
            .0
            .iter()
            .zip(given)
            .fold(0, |all, (a, b)| all | (a ^ b));
        std::hint::black_box(differing) == 0
    }
}

#[cfg(unix)]
fn check_private(file: &File) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let found = file.metadata()?;
    if !found.is_file() {
        bail!("it is not a file");
    }
    if found.permissions().mode() & 0o077 != 0 {
        bail!("others can read or change it: chmod 600 it");
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_file: &File) -> anyhow::Result<()> {
    bail!("who else can read a file can't be checked on this system: use {KEY_ENV}")
}

/// What a request to one listener is held against.
#[derive(Clone)]
pub struct Gate {
    key: HttpKey,
    loopback: bool,
}

impl Gate {
    pub fn new(listen: SocketAddr, key: HttpKey) -> Self {
        Self {
            key,
            loopback: listen.ip().to_canonical().is_loopback(),
        }
    }

    fn check(&self, request: &Request) -> Result<(), StatusCode> {
        let headers = request.headers();
        let host = host(request).ok_or(StatusCode::FORBIDDEN)?;
        if self.loopback && !is_loopback_name(&host) {
            return Err(StatusCode::FORBIDDEN);
        }
        for origin in headers.get_all(header::ORIGIN) {
            let origin = origin_of(origin).ok_or(StatusCode::FORBIDDEN)?;
            let fits = match self.loopback {
                true => is_loopback_name(&origin),
                false => origin == host,
            };
            if !fits {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        // For whether it is up, which says nothing more.
        if request.uri().path() == "/healthz" {
            return Ok(());
        }
        match bearer(headers) {
            Some(given) if self.key.is(given) => Ok(()),
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

pub async fn gate(State(gate): State<Gate>, request: Request, next: Next) -> Response {
    match gate.check(&request) {
        Ok(()) => next.run(request).await,
        Err(StatusCode::UNAUTHORIZED) => {
            let ask = [(header::WWW_AUTHENTICATE, "Bearer")];
            (StatusCode::UNAUTHORIZED, ask).into_response()
        }
        Err(status) => status.into_response(),
    }
}

/// The one host a request names, in its Host header and in its address if that has one too.
fn host(request: &Request) -> Option<Authority> {
    let mut named = request.headers().get_all(header::HOST).iter();
    let header = match named.next() {
        Some(host) => Some(authority(host.to_str().ok()?)?),
        None => None,
    };
    let more = named.next().is_some();
    let address = request.uri().authority().cloned();
    match (header, address) {
        _ if more => None,
        (Some(header), Some(address)) => (header == address).then_some(header),
        (header, address) => header.or(address),
    }
}

/// The host and port of a page's origin. `null`, which a page of no address sends, has none.
fn origin_of(origin: &HeaderValue) -> Option<Authority> {
    let origin = origin.to_str().ok()?;
    let host = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    authority(host)
}

fn authority(text: &str) -> Option<Authority> {
    text.parse::<Authority>()
        .ok()
        .filter(|found| !found.as_str().contains('@'))
}

/// Any port will do: it is another one when the port is forwarded here, as ssh does.
fn is_loopback_name(host: &Authority) -> bool {
    let name = host.host();
    let address = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(name);
    name.eq_ignore_ascii_case("localhost")
        || address
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut given = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(one), None) = (given.next(), given.next()) else {
        return None;
    };
    let (scheme, key) = one.to_str().ok()?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| key.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn asked(listen: &str, path: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut request = Request::builder().uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(axum::body::Body::empty()).unwrap();
        let gate = Gate::new(listen.parse().unwrap(), HttpKey::new(KEY).unwrap());
        gate.check(&request).err().unwrap_or(StatusCode::OK)
    }

    #[test]
    fn a_loopback_address_answers_loopback_names_alone() {
        let key = format!("Bearer {KEY}");
        let with = |host: &str, origin: Option<&str>| {
            let mut headers = vec![("host", host), ("authorization", key.as_str())];
            headers.extend(origin.map(|origin| ("origin", origin)));
            asked("127.0.0.1:8787", "/mcp", &headers)
        };
        for host in [
            "127.0.0.1:8787",
            "localhost:8787",
            "LOCALHOST",
            "[::1]:9",
            "127.0.0.2",
        ] {
            assert_eq!(with(host, None), StatusCode::OK, "{host}");
        }
        for host in [
            "evil.example",
            "evil.example:8787",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "localhost@evil.example",
            "192.168.1.5:8787",
            "0.0.0.0:8787",
            "",
        ] {
            assert_eq!(with(host, None), StatusCode::FORBIDDEN, "{host}");
        }
        for origin in [
            "http://localhost:3000",
            "https://127.0.0.1",
            "http://[::1]:8787",
        ] {
            assert_eq!(
                with("127.0.0.1:8787", Some(origin)),
                StatusCode::OK,
                "{origin}"
            );
        }
        for origin in [
            "https://evil.example",
            "null",
            "file://",
            "http://localhost.evil.example",
            "",
        ] {
            assert_eq!(
                with("127.0.0.1:8787", Some(origin)),
                StatusCode::FORBIDDEN,
                "{origin}"
            );
        }
        // Two hosts, or one in the address and another in the header: neither is believed.
        let two = [
            ("host", "127.0.0.1"),
            ("host", "evil.example"),
            ("authorization", &key),
        ];
        assert_eq!(asked("127.0.0.1:1", "/mcp", &two), StatusCode::FORBIDDEN);
        let one = [("host", "127.0.0.1"), ("authorization", key.as_str())];
        assert_eq!(
            asked("127.0.0.1:1", "http://evil.example/mcp", &one),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            asked("127.0.0.1:1", "/mcp", &one[1..]),
            StatusCode::FORBIDDEN
        );
        // The same address written as IPv6 has the same rule.
        let other = [("host", "evil.example"), ("authorization", key.as_str())];
        assert_eq!(
            asked("[::ffff:127.0.0.1]:1", "/mcp", &other),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn every_address_asks_for_the_key() {
        for listen in [
            "127.0.0.1:8787",
            "[::1]:8787",
            "0.0.0.0:8787",
            "192.168.1.5:8787",
        ] {
            let host = ("host", "127.0.0.1:8787");
            assert_eq!(asked(listen, "/mcp", &[host]), StatusCode::UNAUTHORIZED);
            for wrong in [
                "Bearer",
                "Bearer ",
                "Bearer 0123456789abcdef",
                KEY,
                "Basic YTpi",
            ] {
                let headers = [host, ("authorization", wrong)];
                assert_eq!(
                    asked(listen, "/mcp", &headers),
                    StatusCode::UNAUTHORIZED,
                    "{wrong}"
                );
            }
            let right = format!("bearer {KEY}");
            assert_eq!(
                asked(listen, "/mcp", &[host, ("authorization", &right)]),
                StatusCode::OK
            );
            assert_eq!(asked(listen, "/healthz", &[host]), StatusCode::OK);
        }
    }

    #[test]
    fn another_address_takes_a_page_of_its_own_alone() {
        let key = format!("Bearer {KEY}");
        let with = |origin: &str| {
            let host = ("host", "desk.lan:8787");
            asked(
                "0.0.0.0:8787",
                "/mcp",
                &[host, ("authorization", &key), ("origin", origin)],
            )
        };
        assert_eq!(with("http://desk.lan:8787"), StatusCode::OK);
        assert_eq!(with("https://evil.example"), StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_key_is_given_once_and_is_long_enough() {
        assert!(HttpKey::find(None, None).is_err());
        assert!(HttpKey::find(Some(String::new()), None).is_err());
        assert!(HttpKey::find(Some("short".into()), None).is_err());
        assert!(HttpKey::find(Some("sixteen or more, but spaces".into()), None).is_err());
        let found = HttpKey::find(Some(format!("{KEY}\n")), None).unwrap();
        assert!(found.is(KEY) && !found.is("") && !found.is(&KEY[1..]));
        assert!(HttpKey::find(Some(KEY.into()), Some(Path::new("/nowhere"))).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_is_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let name = format!("ruxn-mcp-key-{}", uuid::Uuid::new_v4());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, format!("{KEY}\n")).unwrap();
        let with_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            HttpKey::find(None, Some(&path))
        };
        for open in [0o644, 0o640, 0o620, 0o604] {
            assert!(with_mode(open).is_err(), "{open:o}");
        }
        assert!(with_mode(0o600).unwrap().is(KEY));
        std::fs::remove_file(&path).unwrap();
        assert!(HttpKey::find(None, Some(&std::env::temp_dir())).is_err());
    }
}
