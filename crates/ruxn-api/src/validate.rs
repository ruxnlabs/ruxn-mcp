use crate::input::{
    ClipboardRequest, InputAction, InputRequest, ResizeRequest, ScreenshotParams, StepRequest,
};
use crate::target::CreateSnapshotRequest;

pub const MAX_ACTIONS_PER_CALL: usize = 64;
pub const MAX_TEXT_BYTES: usize = 65_535;
pub const MAX_WAIT_MS: u64 = 10_000;
pub const MAX_SETTLE_MS: u64 = 10_000;
pub const MIN_DISPLAY_DIM: u32 = 64;
pub const MAX_DISPLAY_DIM: u32 = 8192;
pub const MAX_SCREENSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ID_LEN: usize = 128;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

/// Validates a target, machine, or snapshot identifier against path traversal and flag/shell hazards.
pub fn validate_identifier(kind: &str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(ValidationError::Invalid(format!(
            "{kind} length must be 1..={MAX_ID_LEN}"
        )));
    }
    if value.starts_with('-') || value.contains("..") {
        return Err(ValidationError::Invalid(format!(
            "{kind} cannot start with '-' or contain '..'"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(ValidationError::Invalid(format!(
            "{kind} contains disallowed characters"
        )));
    }
    Ok(())
}

pub fn validate_screenshot_params(params: &ScreenshotParams) -> Result<(), ValidationError> {
    if let Some(q) = params.quality
        && !(1..=100).contains(&q)
    {
        return Err(ValidationError::Invalid(
            "screenshot quality must be 1..=100".into(),
        ));
    }
    if let Some(w) = params.max_width
        && !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&w)
    {
        return Err(ValidationError::Invalid(format!(
            "screenshot max_width must be {MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM}"
        )));
    }
    Ok(())
}

pub fn validate_resize_request(req: &ResizeRequest) -> Result<(), ValidationError> {
    if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&req.width)
        || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&req.height)
    {
        return Err(ValidationError::Invalid(format!(
            "display dimensions must be {MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM}"
        )));
    }
    if let Some(s) = req.scale
        && (!s.is_finite() || !(0.5..=4.0).contains(&s))
    {
        return Err(ValidationError::Invalid(
            "display scale must be 0.5..=4.0".into(),
        ));
    }
    if let Some(r) = req.refresh
        && !(15..=360).contains(&r)
    {
        return Err(ValidationError::Invalid(
            "display refresh must be 15..=360".into(),
        ));
    }
    Ok(())
}

pub fn validate_input_request(req: &InputRequest) -> Result<(), ValidationError> {
    if req.actions.is_empty() || req.actions.len() > MAX_ACTIONS_PER_CALL {
        return Err(ValidationError::Invalid(format!(
            "actions count must be 1..={MAX_ACTIONS_PER_CALL}"
        )));
    }
    for action in &req.actions {
        validate_action(action)?;
    }
    Ok(())
}

pub fn validate_step_request(req: &StepRequest) -> Result<(), ValidationError> {
    validate_input_request(&InputRequest {
        coord_space: req.coord_space,
        actions: req.actions.clone(),
    })?;
    if let Some(ms) = req.settle_ms
        && ms > MAX_SETTLE_MS
    {
        return Err(ValidationError::Invalid(format!(
            "settle_ms cannot exceed {MAX_SETTLE_MS}"
        )));
    }
    validate_screenshot_params(&req.screenshot)?;
    Ok(())
}

pub fn validate_clipboard_request(req: &ClipboardRequest) -> Result<(), ValidationError> {
    if req.op != "set" {
        return Err(ValidationError::Invalid(format!(
            "unsupported clipboard op '{}'",
            req.op
        )));
    }
    if req.text.len() > MAX_TEXT_BYTES {
        return Err(ValidationError::Invalid(format!(
            "clipboard text exceeds {MAX_TEXT_BYTES} bytes"
        )));
    }
    Ok(())
}

pub fn validate_snapshot_request(req: &CreateSnapshotRequest) -> Result<(), ValidationError> {
    validate_identifier("snapshot name", &req.name)
}

fn validate_action(action: &InputAction) -> Result<(), ValidationError> {
    match action {
        InputAction::Move { x, y } => check_pair(*x, *y),
        InputAction::Click { x, y, .. }
        | InputAction::DoubleClick { x, y, .. }
        | InputAction::MouseDown { x, y, .. }
        | InputAction::MouseUp { x, y, .. } => {
            if let (Some(px), Some(py)) = (x, y) {
                check_pair(*px, *py)?;
            }
            Ok(())
        }
        InputAction::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            ..
        } => {
            check_pair(*from_x, *from_y)?;
            check_pair(*to_x, *to_y)
        }
        InputAction::Scroll { dx, dy } => check_pair(*dx, *dy),
        InputAction::Key { key } => {
            if key.trim().is_empty() || key.len() > 32 {
                return Err(ValidationError::Invalid("invalid key length".into()));
            }
            Ok(())
        }
        InputAction::Hotkey { keys } => {
            if keys.is_empty() || keys.len() > 8 {
                return Err(ValidationError::Invalid(
                    "hotkey must contain 1..=8 keys".into(),
                ));
            }
            Ok(())
        }
        InputAction::Text { text } => {
            if text.len() > MAX_TEXT_BYTES {
                return Err(ValidationError::Invalid(format!(
                    "text exceeds {MAX_TEXT_BYTES} bytes"
                )));
            }
            Ok(())
        }
        InputAction::WaitMs { ms } => {
            if *ms > MAX_WAIT_MS {
                return Err(ValidationError::Invalid(format!(
                    "wait_ms cannot exceed {MAX_WAIT_MS}"
                )));
            }
            Ok(())
        }
    }
}

fn check_pair(a: f32, b: f32) -> Result<(), ValidationError> {
    if !a.is_finite() || !b.is_finite() {
        return Err(ValidationError::Invalid(
            "coordinates and deltas must be finite".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{CoordSpace, MouseButton};

    #[test]
    fn rejects_unsafe_identifiers() {
        assert!(validate_identifier("target", "win-11").is_ok());
        assert!(validate_identifier("target", "10.0.0.1:7791").is_ok());
        assert!(validate_identifier("target", "").is_err());
        assert!(validate_identifier("target", "-rf").is_err());
        assert!(validate_identifier("target", "../etc").is_err());
        assert!(validate_identifier("target", "vm;rm -rf /").is_err());
    }

    #[test]
    fn enforces_input_and_screenshot_bounds() {
        let too_many = InputRequest {
            coord_space: CoordSpace::Pixels,
            actions: vec![
                InputAction::Click {
                    x: Some(1.0),
                    y: Some(2.0),
                    button: MouseButton::Left
                };
                MAX_ACTIONS_PER_CALL + 1
            ],
        };
        assert!(validate_input_request(&too_many).is_err());

        let bad_shot = ScreenshotParams {
            max_width: Some(16384),
            ..Default::default()
        };
        assert!(validate_screenshot_params(&bad_shot).is_err());
    }
}
