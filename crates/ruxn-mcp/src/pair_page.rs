//! The page on which a person lets a device into a machine, or turns it away.

use ruxn_backend::PairState;

use crate::secure_input_page::{escape, titled};

const TITLE: &str = "A device for this machine";
/// The page asks again by itself, as it runs no script: a device that comes is shown within this.
const AGAIN: &str = "<meta http-equiv=\"refresh\" content=\"2\">";

pub fn show(target: &str, state: &PairState) -> String {
    let target = escape(target);
    if let Some(ended) = &state.ended {
        return titled(TITLE, "", &format!("<h1>{}</h1>", escape(&over(ended))));
    }
    let Some(device) = &state.waiting else {
        let body = format!(
            "<h1>Waiting for a device</h1>\
             <p>Pairing is open for <b>{target}</b>. Open the link you were given in the remoteman app \
             on your device. It will show six digits, and so will this page.</p>\
             <form method=\"post\"><p><button type=\"submit\" name=\"answer\" value=\"close\">Close \
             pairing</button></p></form>"
        );
        return titled(TITLE, AGAIN, &body);
    };
    let body = format!(
        "<h1>A device asks to be let into {target}</h1>\
         <p>It calls itself <b>{name}</b> and shows these digits:</p><p class=\"code\">{code}</p>\
         <p class=\"small\">Accept only if this is your device and it shows the same digits. A device \
         you accept can see this machine's screen and use it, now and later, until you remove it in \
         Guesthouse. The name is the device's own word and proves nothing.</p>\
         <form method=\"post\"><input type=\"hidden\" name=\"device\" value=\"{mark}\">\
         <p><button class=\"go\" type=\"submit\" name=\"answer\" value=\"accept\">The digits match: \
         accept</button> <button type=\"submit\" name=\"answer\" value=\"decline\">Decline</button></p>\
         </form><p class=\"small\">It waits about {seconds} more seconds.</p>",
        name = escape(&device.name),
        code = escape(&device.code),
        mark = escape(&device.fingerprint),
        seconds = device.seconds,
    );
    titled(TITLE, AGAIN, &body)
}

/// How a pairing ended, for the person. Guesthouse's own words for what went wrong are shown.
fn over(ended: &str) -> String {
    match ended {
        "paired" => "The device was let in. You can close this page.".to_owned(),
        "declined" => "The device was turned away.".to_owned(),
        "timeout" => "Pairing closed: no device came, or nobody answered in time.".to_owned(),
        "asked" => "Pairing was closed.".to_owned(),
        other => format!("Pairing ended: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruxn_backend::Waiting;

    #[test]
    fn what_a_device_calls_itself_cannot_become_markup() {
        let waiting = Waiting {
            name: "<img src=x onerror=1>".into(),
            code: "123 456".into(),
            fingerprint: "ab\"cd".into(),
            seconds: 40,
        };
        let state = PairState {
            open: false,
            waiting: Some(waiting),
            ended: None,
        };
        let page = show("vm<1>", &state);
        assert!(!page.contains("<img") && page.contains("&lt;img src=x onerror=1&gt;"));
        assert!(page.contains("value=\"ab&quot;cd\"") && page.contains("vm&lt;1&gt;"));
        assert!(page.contains("123 456") && page.contains("value=\"accept\""));
    }

    #[test]
    fn a_page_with_nothing_left_to_answer_has_no_buttons_and_asks_no_more() {
        let open = PairState {
            open: true,
            ..PairState::default()
        };
        assert!(show("vm", &open).contains("http-equiv=\"refresh\""));
        assert!(!show("vm", &open).contains("value=\"accept\""));
        let ended = PairState {
            ended: Some("paired".into()),
            ..PairState::default()
        };
        let page = show("vm", &ended);
        assert!(!page.contains("<form") && !page.contains("refresh") && page.contains("let in"));
    }
}
