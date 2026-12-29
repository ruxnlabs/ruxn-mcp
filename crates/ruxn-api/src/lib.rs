//! Shared v1 contract types, HTTP header constants, and input validation.

pub mod exec;
pub mod input;
pub mod lens;
pub mod redact;
pub mod target;
pub mod validate;

pub use exec::*;
pub use input::*;
pub use lens::*;
pub use redact::*;
pub use target::*;
pub use validate::*;

pub const API_VERSION: &str = "v1";

pub const HEADER_DISPLAY_WIDTH: &str = "X-Display-Width";
pub const HEADER_DISPLAY_HEIGHT: &str = "X-Display-Height";
pub const HEADER_FRAME_NUMBER: &str = "X-Frame-Number";
pub const HEADER_CAPTURE_US: &str = "X-Capture-Us";
pub const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";
