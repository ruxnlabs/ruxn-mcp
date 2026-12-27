//! Letting a person's device into a machine, with no Guesthouse window open.
//!
//! `human_takeover` gives a link, and a device the machine has not paired with is refused. This
//! opens pairing for the machine and serves a page on this computer where a person sees the device
//! that came, by the name it gives and six digits it shows too, and accepts it or turns it away.
//! The model gets the page's link to pass on and learns only how it ended. It is told neither the
//! device's name nor the digits: the name is whatever a stranger's device chose to say.
//!
//! The page is served on the loopback address only, under a random path. That keeps the answer out
//! of the conversation; it does not stop a program that already runs on this computer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};
use ruxn_api::{StreamMode, StreamTokenRequest};
use ruxn_backend::{Backend, PairAnswer, PairState, Pairing};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OnceCell};

use crate::pair_page;
use crate::secure_input_page as page;
use crate::tools::{ToolResult, sanitize_error, schema_json, tool_def};

/// How long a pairing that has ended can still be asked about.
const KEPT: Duration = Duration::from_secs(600);
const DEFAULT_OPEN: u64 = 300;
const OPEN_RANGE: std::ops::RangeInclusive<u64> = 30..=900;
const DEFAULT_WAIT: u64 = 60;
const MOST_WAIT: u64 = 300;

pub const TOOL: &str = "pair_device";
const DESCRIPTION: &str = "Let a person's own device (phone, laptop) into a Guesthouse machine whose \
remote view is on, when human_takeover's link is refused because the device is not paired. Call with \
target_id: pairing opens for a few minutes and you get approve_url, a page on the computer the machine \
runs on, and the link for the device. Give the person both: they open the link on their device, and on \
approve_url they compare six digits and accept or decline. Then call again with request_id to wait. \
You cannot accept a device, and you are not told its name or the digits.";

#[derive(Debug, Deserialize, JsonSchema)]
struct Args {
    /// The machine to pair a device with. For a new request.
    #[serde(default)]
    target_id: Option<String>,
    /// How long pairing stays open for a device to come: 300 unless given, 30 to 900.
    #[serde(default)]
    open_seconds: Option<u64>,
    /// A request made earlier: wait for how it ends.
    #[serde(default)]
    request_id: Option<String>,
    /// How long to wait, 60 unless given, 300 at most.
    #[serde(default)]
    wait_seconds: Option<u64>,
}

struct Held {
    target_id: String,
    made: Instant,
    pairing: Pairing,
}

pub struct PairDevices {
    backend: Arc<dyn Backend>,
    held: Mutex<HashMap<String, Arc<Held>>>,
    address: OnceCell<SocketAddr>,
}

#[derive(Debug, Deserialize)]
struct Sent {
    #[serde(default)]
    answer: String,
    /// The device the page showed when the button was pressed.
    #[serde(default)]
    device: String,
}

/// The one word the model is given for where a pairing stands.
fn status(state: &PairState) -> &'static str {
    match state.ended.as_deref() {
        Some("paired") => "paired",
        Some("declined") => "declined",
        Some("timeout") => "timed_out",
        Some("asked") => "closed",
        Some(_) => "failed",
        None if state.waiting.is_some() => "device_waiting",
        None => "open",
    }
}

impl PairDevices {
    pub fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            held: Mutex::default(),
            address: OnceCell::new(),
        })
    }

    pub fn tool_definition() -> Value {
        tool_def(TOOL, DESCRIPTION, schema_json::<Args>())
    }

    pub async fn call(self: &Arc<Self>, args: Value) -> ToolResult {
        let args: Args = match serde_json::from_value(if args.is_null() { json!({}) } else { args })
        {
            Ok(args) => args,
            Err(error) => return ToolResult::err(format!("invalid arguments: {error}")),
        };
        match (&args.request_id, &args.target_id) {
            (Some(id), _) => {
                self.wait(id, args.wait_seconds.unwrap_or(DEFAULT_WAIT))
                    .await
            }
            (None, Some(target)) => self.open(target, args.open_seconds).await,
            (None, None) => ToolResult::err("give target_id, or request_id to wait"),
        }
    }

    async fn open(self: &Arc<Self>, target_id: &str, seconds: Option<u64>) -> ToolResult {
        let seconds = seconds.unwrap_or(DEFAULT_OPEN);
        if !OPEN_RANGE.contains(&seconds) {
            return ToolResult::err("open_seconds must be 30 to 900");
        }
        let address = match self.listening().await {
            Ok(address) => address,
            Err(error) => {
                return ToolResult::err(format!("the approval page couldn't be served: {error}"));
            }
        };
        // The link first: a target with no remote view is refused before anything is opened.
        let ask = StreamTokenRequest {
            mode: StreamMode::Control,
        };
        let link = match self.backend.stream_token(target_id, ask).await {
            Ok(link) => link,
            Err(error) => return ToolResult::err(sanitize_error(&error)),
        };
        let mut held = self.held.lock().await;
        held.retain(|_, one| one.pairing.now().ended.is_none() || one.made.elapsed() < KEPT);
        // One pairing a machine: a second ask is answered with the one that is open.
        let open = held
            .iter()
            .find(|(_, one)| one.target_id == target_id && one.pairing.now().ended.is_none());
        let id = match open {
            Some((id, _)) => id.clone(),
            None => {
                let pairing = match self.backend.open_pairing(target_id, seconds).await {
                    Ok(pairing) => pairing,
                    Err(error) => return ToolResult::err(sanitize_error(&error)),
                };
                let id = format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                );
                let one = Held {
                    target_id: target_id.to_owned(),
                    made: Instant::now(),
                    pairing,
                };
                held.insert(id.clone(), Arc::new(one));
                id
            }
        };
        ToolResult::text(json!({
            "request_id": id,
            "approve_url": format!("http://{address}/p/{id}"),
            "device_link": link.remoteman_uri,
            "fingerprint": link.fingerprint,
            "open_for_seconds": seconds,
            "next": "Give the person device_link to open in the remoteman app on their device, and \
                     approve_url to open in a browser on the computer the machine runs on. There \
                     they compare six digits with their device and accept. A device that asks waits \
                     about a minute. Then call pair_device with request_id to wait.",
        }))
    }

    /// Returns when the pairing's status is no longer what it was when asked, or the time is up.
    async fn wait(&self, id: &str, seconds: u64) -> ToolResult {
        let Some(one) = self.held.lock().await.get(id).cloned() else {
            return ToolResult::err("no such request: it was never made, or has ended long ago");
        };
        let deadline = Instant::now() + Duration::from_secs(seconds.min(MOST_WAIT));
        let mut state = one.pairing.watch();
        let was = status(&state.borrow_and_update());
        loop {
            let now = one.pairing.now();
            let left = deadline.saturating_duration_since(Instant::now());
            if status(&now) != was || now.ended.is_some() || left.is_zero() {
                let mut said = json!({ "status": status(&now) });
                if let Some(why) = now.ended.filter(|_| status(&one.pairing.now()) == "failed") {
                    said["why"] = json!(why);
                }
                return ToolResult::text(said);
            }
            let _ = tokio::time::timeout(left, state.changed()).await;
        }
    }

    pub async fn close_all(&self) {
        let active: Vec<Arc<Held>> = {
            let held = self.held.lock().await;
            held.values()
                .filter(|one| one.pairing.now().ended.is_none())
                .cloned()
                .collect()
        };
        for one in active {
            let mut state = one.pairing.watch();
            if state.borrow_and_update().ended.is_some() {
                continue;
            }
            one.pairing.answer(PairAnswer::Close).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while state.changed().await.is_ok() && state.borrow().ended.is_none() {}
            })
            .await;
        }
    }

    async fn listening(self: &Arc<Self>) -> std::io::Result<SocketAddr> {
        let serve = || async {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
            let address = listener.local_addr()?;
            let app = Router::new()
                .route("/p/{id}", get(show).post(take))
                .layer(middleware::from_fn_with_state(
                    address,
                    page::only_this_computer,
                ))
                .with_state(self.clone());
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, app).await {
                    tracing::warn!("the approval page stopped: {error}");
                }
            });
            Ok::<_, std::io::Error>(address)
        };
        self.address.get_or_try_init(serve).await.copied()
    }
}

fn gone() -> Response {
    (
        StatusCode::GONE,
        Html(page::note("This link is not in use.")),
    )
        .into_response()
}

async fn show(State(pairs): State<Arc<PairDevices>>, Path(id): Path<String>) -> Response {
    match pairs.held.lock().await.get(&id) {
        Some(one) => Html(pair_page::show(&one.target_id, &one.pairing.now())).into_response(),
        None => gone(),
    }
}

async fn take(
    State(pairs): State<Arc<PairDevices>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(sent): Form<Sent>,
) -> Response {
    if !page::from_this_page(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(one) = pairs.held.lock().await.get(&id).cloned() else {
        return gone();
    };
    let now = one.pairing.now();
    // An answer is for the device the page showed. One that came since is shown first.
    let same = now
        .waiting
        .as_ref()
        .is_some_and(|device| !device.fingerprint.is_empty() && device.fingerprint == sent.device);
    let answer = match sent.answer.as_str() {
        "accept" if same => Some(PairAnswer::Accept),
        "decline" if same => Some(PairAnswer::Decline),
        "close" if now.waiting.is_none() => Some(PairAnswer::Close),
        _ => None,
    };
    if let Some(answer) = answer {
        let mut state = one.pairing.watch();
        state.borrow_and_update();
        one.pairing.answer(answer).await;
        // The page that follows shows how it went, not the question again.
        let _ = tokio::time::timeout(Duration::from_secs(15), async {
            while state.changed().await.is_ok() && *state.borrow() == now {}
        })
        .await;
    }
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, format!("/p/{id}"))],
    )
        .into_response()
}
