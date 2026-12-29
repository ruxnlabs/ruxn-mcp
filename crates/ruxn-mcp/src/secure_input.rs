//! A field the person fills in, and the model never sees.
//!
//! A password, a sign-in name, a one-time code: the model driving a machine should not be given
//! these, and most will not type them. `secure_input` hands the field to the person instead. The
//! model gets a link on this computer and passes it on; the person opens it, sees the machine's
//! screen and types the text; it goes to the machine as key presses. The model learns only that it
//! was entered, cancelled, or never came.
//!
//! It is for the machine as it ran when the model asked. If that was turned off or started again
//! since, or its name is another machine's, the field is gone, and the text goes nowhere.
//!
//! The page is served on the loopback address only, under a random single-use path that stops
//! working after ten minutes. Nothing typed is logged, stored or returned.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};
use ruxn_api::{CoordSpace, ImageFormat, InputAction, InputRequest, ScreenshotParams};
use ruxn_backend::{Backend, ScreenOf};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, OnceCell};

use crate::secure_input_page as page;
use crate::tools::{ToolResult, schema_json, tool_def};

const LIFETIME: Duration = Duration::from_secs(600);
const DEFAULT_WAIT: u64 = 60;
const MOST_WAIT: u64 = 300;
const MOST_LABEL: usize = 200;
const PREVIEW_WIDTH: u32 = 960;

pub const TOOL: &str = "secure_input";
const DESCRIPTION: &str = "Have the person type into the target's focused field themselves: a password \
(sign-in, sudo, UAC), an email or account name, a one-time code, a card number, anything you must not \
or cannot supply. First click the field so it has focus. Call with target_id and label to get a link on \
the person's computer; give them the link and do not ask for the value in chat. Then call again with \
request_id to wait. You are told only whether it was entered.";

#[derive(Debug, Deserialize, JsonSchema)]
struct Args {
    /// The machine whose focused field the text goes to. For a new request.
    #[serde(default)]
    target_id: Option<String>,
    /// What the field is, in a few words the person will read, such as "sudo password for desk".
    #[serde(default)]
    label: Option<String>,
    /// Hide the text as it is typed on the page. On unless set to false.
    #[serde(default)]
    secret: Option<bool>,
    /// Press Enter in the machine after the text.
    #[serde(default)]
    press_enter: bool,
    /// A request made earlier: wait for the person to answer it.
    #[serde(default)]
    request_id: Option<String>,
    /// How long to wait for the answer, 60 unless given, 300 at most.
    #[serde(default)]
    wait_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Waiting,
    /// The text is on its way to the machine; a second send must not type it twice.
    Sending,
    Entered,
    Cancelled,
    /// The screen that the text was for is gone.
    TargetChanged,
}

struct Pending {
    target_id: String,
    screen: Option<ScreenOf>,
    label: String,
    secret: bool,
    press_enter: bool,
    made: Instant,
    answer: Answer,
    changed: Arc<Notify>,
}

pub struct SecureInputs {
    backend: Arc<dyn Backend>,
    pending: Mutex<HashMap<String, Pending>>,
    address: OnceCell<SocketAddr>,
}

#[derive(Debug, Deserialize)]
struct Sent {
    #[serde(default)]
    value: String,
    #[serde(default)]
    enter: Option<String>,
    #[serde(default)]
    cancel: Option<String>,
}

impl SecureInputs {
    pub fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            pending: Mutex::default(),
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
            (None, Some(target)) => self.ask(target, &args).await,
            (None, None) => ToolResult::err("give target_id and label, or request_id to wait"),
        }
    }

    async fn ask(self: &Arc<Self>, target_id: &str, args: &Args) -> ToolResult {
        let label = args.label.as_deref().unwrap_or("").trim();
        if label.is_empty() || label.len() > MOST_LABEL {
            return ToolResult::err(format!(
                "label must say what the field is, in 1..={MOST_LABEL} bytes"
            ));
        }
        // A target that can't be seen can't be typed into: say so now, not after the person typed.
        let seen = self.backend.screenshot(target_id, preview()).await;
        let screen = match seen {
            Ok(_) => self.backend.screen_of(target_id).await,
            Err(error) => Err(error),
        };
        let screen = match screen {
            Ok(screen) => screen,
            Err(error) => {
                return ToolResult::err(format!(
                    "target '{target_id}' can't take input now: {error}"
                ));
            }
        };
        let address = match self.listening().await {
            Ok(address) => address,
            Err(error) => {
                return ToolResult::err(format!("the input page couldn't be served: {error}"));
            }
        };
        let id = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut pending = self.pending.lock().await;
        pending.retain(|_, ask| ask.made.elapsed() < LIFETIME);
        pending.insert(
            id.clone(),
            Pending {
                target_id: target_id.to_owned(),
                screen,
                label: label.to_owned(),
                secret: args.secret.unwrap_or(true),
                press_enter: args.press_enter,
                made: Instant::now(),
                answer: Answer::Waiting,
                changed: Arc::new(Notify::new()),
            },
        );
        ToolResult::text(json!({
            "request_id": id,
            "url": format!("http://{address}/i/{id}"),
            "expires_in_seconds": LIFETIME.as_secs(),
            "next": "Give the person this link and ask them to type the value there, not in chat. \
                     Then call secure_input with request_id to wait.",
        }))
    }

    async fn wait(&self, id: &str, seconds: u64) -> ToolResult {
        let deadline = Instant::now() + Duration::from_secs(seconds.min(MOST_WAIT));
        loop {
            let changed = {
                let pending = self.pending.lock().await;
                let Some(ask) = pending.get(id) else {
                    return ToolResult::err("no such request: it was never made, or has expired");
                };
                let status = match ask.answer {
                    Answer::Entered => Some("entered"),
                    Answer::Cancelled => Some("cancelled"),
                    Answer::TargetChanged => Some("target_changed"),
                    _ if ask.made.elapsed() >= LIFETIME => Some("expired"),
                    _ if Instant::now() >= deadline => Some("pending"),
                    _ => None,
                };
                if let Some(status) = status {
                    return ToolResult::text(json!({ "status": status }));
                }
                ask.changed.clone()
            };
            let left = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left, changed.notified()).await;
        }
    }

    async fn listening(self: &Arc<Self>) -> std::io::Result<SocketAddr> {
        let serve = || async {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
            let address = listener.local_addr()?;
            let app = Router::new()
                .route("/i/{id}", get(show).post(take))
                .route("/i/{id}/screen.jpg", get(screen))
                .layer(middleware::from_fn_with_state(
                    address,
                    page::only_this_computer,
                ))
                .with_state(self.clone());
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, app).await {
                    tracing::warn!("the secure input page stopped: {error}");
                }
            });
            Ok::<_, std::io::Error>(address)
        };
        self.address.get_or_try_init(serve).await.copied()
    }

    /// What the page shows for `id`, if it is still waiting for its text.
    async fn waiting(&self, id: &str) -> Option<(String, String, bool, bool)> {
        let pending = self.pending.lock().await;
        let ask = pending.get(id)?;
        let open = ask.answer == Answer::Waiting && ask.made.elapsed() < LIFETIME;
        open.then(|| {
            (
                ask.target_id.clone(),
                ask.label.clone(),
                ask.secret,
                ask.press_enter,
            )
        })
    }

    /// Whether the screen that the text for `id` was meant for is gone, which ends the request. A
    /// target that can't be reached just now may still be the same.
    async fn is_changed(&self, id: &str) -> bool {
        let (target, screen) = match self.pending.lock().await.get(id) {
            Some(ask) => (ask.target_id.clone(), ask.screen.clone()),
            None => return false,
        };
        let changed = screen.is_some()
            && matches!(self.backend.screen_of(&target).await, Ok(now) if now != screen);
        if changed {
            self.settle(id, Answer::TargetChanged).await;
        }
        changed
    }

    async fn settle(&self, id: &str, answer: Answer) {
        if let Some(ask) = self.pending.lock().await.get_mut(id) {
            ask.answer = answer;
            ask.changed.notify_waiters();
        }
    }
}

fn preview() -> ScreenshotParams {
    ScreenshotParams {
        format: ImageFormat::Jpeg,
        quality: Some(70),
        max_width: Some(PREVIEW_WIDTH),
    }
}

fn target_changed() -> Response {
    let why = "The machine was turned off or started again since this link was made, or its name is \
another machine's now. This link is over.";
    (StatusCode::GONE, Html(page::note(why))).into_response()
}

async fn show(State(inputs): State<Arc<SecureInputs>>, Path(id): Path<String>) -> Response {
    if inputs.waiting(&id).await.is_some() && inputs.is_changed(&id).await {
        return target_changed();
    }
    match inputs.waiting(&id).await {
        Some((target, label, secret, enter)) => {
            Html(page::form(&target, &label, secret, enter, None)).into_response()
        }
        None => (
            StatusCode::GONE,
            Html(page::note("This link has been used or has expired.")),
        )
            .into_response(),
    }
}

async fn screen(State(inputs): State<Arc<SecureInputs>>, Path(id): Path<String>) -> Response {
    let Some((target, ..)) = inputs.waiting(&id).await else {
        return StatusCode::GONE.into_response();
    };
    if inputs.is_changed(&id).await {
        return StatusCode::GONE.into_response();
    }
    match inputs.backend.screenshot(&target, preview()).await {
        Ok(shot) => (
            [(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"))],
            shot.bytes,
        )
            .into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn take(
    State(inputs): State<Arc<SecureInputs>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(sent): Form<Sent>,
) -> Response {
    if !page::from_this_page(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let gone = || {
        (
            StatusCode::GONE,
            Html(page::note("This link has been used or has expired.")),
        )
            .into_response()
    };
    let Some((target, label, secret, _)) = inputs.waiting(&id).await else {
        return gone();
    };
    if sent.cancel.is_some() {
        inputs.settle(&id, Answer::Cancelled).await;
        return Html(page::note("Cancelled. Nothing was typed.")).into_response();
    }
    let enter = sent.enter.is_some();
    if sent.value.is_empty() {
        return Html(page::form(
            &target,
            &label,
            secret,
            enter,
            Some("Nothing was typed."),
        ))
        .into_response();
    }
    let screen = {
        // Claimed before the await, so the same text is never typed twice.
        let mut pending = inputs.pending.lock().await;
        match pending.get_mut(&id) {
            Some(ask) if ask.answer == Answer::Waiting => {
                ask.answer = Answer::Sending;
                ask.screen.clone()
            }
            _ => return gone(),
        }
    };
    let mut actions = vec![InputAction::Text { text: sent.value }];
    if enter {
        actions.push(InputAction::Key {
            key: "enter".into(),
        });
    }
    let typed = inputs
        .backend
        .input_for(
            &target,
            screen.as_ref(),
            InputRequest {
                coord_space: CoordSpace::Pixels,
                actions,
            },
        )
        .await;
    match typed {
        Ok(_) => {
            inputs.settle(&id, Answer::Entered).await;
            Html(page::note(&format!(
                "Typed into {target}. You can close this page."
            )))
            .into_response()
        }
        Err(_) if inputs.is_changed(&id).await => target_changed(),
        Err(_) => {
            // The reason may quote what was typed, so it is not shown to anyone.
            inputs.settle(&id, Answer::Waiting).await;
            let why =
                "The machine did not take it. It may have characters its keyboard can't type.";
            Html(page::form(&target, &label, secret, enter, Some(why))).into_response()
        }
    }
}
