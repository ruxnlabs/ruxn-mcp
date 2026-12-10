//! Pointer positions in the pixels of the picture the caller last saw.
//!
//! A screenshot is scaled down for the model (1280 wide unless asked otherwise) while the screen
//! behind it keeps its own size, so a position read off the picture is not a position on the
//! screen. This keeps the size of the last picture returned for each target and turns pixel
//! positions into fractions of it before they reach the transport, which maps fractions onto the
//! screen's real size.

use std::collections::HashMap;

use ruxn_api::{
    CoordSpace, InputAction, InputRequest, InputResponse, ScreenshotData, ScreenshotParams,
};
use tokio::sync::Mutex;

use crate::BackendResult;
use crate::transport::DisplayTransport;

#[derive(Default)]
pub struct ShotSpaces {
    sizes: Mutex<HashMap<String, (u32, u32)>>,
}

impl ShotSpaces {
    pub async fn forget(&self, id: &str) {
        self.sizes.lock().await.remove(id);
    }

    /// Takes a screenshot and remembers its size as the space later pixel positions are in.
    pub async fn screenshot(
        &self,
        id: &str,
        transport: &dyn DisplayTransport,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        let shot = transport.screenshot(params).await?;
        if shot.width > 0 && shot.height > 0 {
            self.sizes
                .lock()
                .await
                .insert(id.to_owned(), (shot.width, shot.height));
        }
        Ok(shot)
    }

    /// Sends input, with pixel positions read as positions in the last screenshot of `id`.
    /// With no screenshot yet, one is taken first so there is a picture to measure against.
    pub async fn input(
        &self,
        id: &str,
        transport: &dyn DisplayTransport,
        req: InputRequest,
    ) -> BackendResult<InputResponse> {
        if req.coord_space != CoordSpace::Pixels || !req.actions.iter().any(has_position) {
            return transport.input(req).await;
        }
        let known = self.sizes.lock().await.get(id).copied();
        let (width, height) = match known {
            Some(size) => size,
            None => {
                let shot = self
                    .screenshot(id, transport, ScreenshotParams::default())
                    .await?;
                (shot.width.max(1), shot.height.max(1))
            }
        };
        transport
            .input(InputRequest {
                coord_space: CoordSpace::Normalized,
                actions: to_fractions(req.actions, width, height),
            })
            .await
    }
}

fn has_position(action: &InputAction) -> bool {
    match action {
        InputAction::Move { .. } | InputAction::Drag { .. } => true,
        InputAction::Click { x, y, .. }
        | InputAction::DoubleClick { x, y, .. }
        | InputAction::MouseDown { x, y, .. }
        | InputAction::MouseUp { x, y, .. } => x.is_some() || y.is_some(),
        _ => false,
    }
}

/// The middle of pixel `value` as a fraction of `extent` pixels.
fn fraction(value: f32, extent: u32) -> f32 {
    ((value + 0.5) / extent.max(1) as f32).clamp(0.0, 1.0)
}

pub fn to_fractions(actions: Vec<InputAction>, width: u32, height: u32) -> Vec<InputAction> {
    let fx = |x: f32| fraction(x, width);
    let fy = |y: f32| fraction(y, height);
    actions
        .into_iter()
        .map(|action| match action {
            InputAction::Move { x, y } => InputAction::Move { x: fx(x), y: fy(y) },
            InputAction::Click { x, y, button } => InputAction::Click {
                x: x.map(fx),
                y: y.map(fy),
                button,
            },
            InputAction::DoubleClick { x, y, button } => InputAction::DoubleClick {
                x: x.map(fx),
                y: y.map(fy),
                button,
            },
            InputAction::MouseDown { x, y, button } => InputAction::MouseDown {
                x: x.map(fx),
                y: y.map(fy),
                button,
            },
            InputAction::MouseUp { x, y, button } => InputAction::MouseUp {
                x: x.map(fx),
                y: y.map(fy),
                button,
            },
            InputAction::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                steps,
            } => InputAction::Drag {
                from_x: fx(from_x),
                from_y: fy(from_y),
                to_x: fx(to_x),
                to_y: fy(to_y),
                button,
                steps,
            },
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruxn_api::MouseButton;

    #[test]
    fn a_pixel_of_the_picture_becomes_the_same_spot_on_a_larger_screen() {
        let out = to_fractions(
            vec![InputAction::Click {
                x: Some(730.0),
                y: Some(704.0),
                button: MouseButton::Left,
            }],
            1280,
            720,
        );
        let InputAction::Click {
            x: Some(x),
            y: Some(y),
            ..
        } = out[0]
        else {
            panic!("expected a click");
        };
        // On the 1920x1080 screen behind that picture: 1.5 times the picture's position.
        assert!((x * 1920.0 - 1095.75).abs() < 0.01);
        assert!((y * 1080.0 - 1056.75).abs() < 0.01);
    }

    #[test]
    fn keys_and_waits_pass_through_and_need_no_picture() {
        let actions = vec![
            InputAction::Key {
                key: "enter".into(),
            },
            InputAction::WaitMs { ms: 5 },
            InputAction::Click {
                x: None,
                y: None,
                button: MouseButton::Left,
            },
        ];
        assert!(!actions.iter().any(has_position));
        assert_eq!(to_fractions(actions.clone(), 1280, 720), actions);
    }
}
