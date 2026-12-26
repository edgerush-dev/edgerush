//! A tap's lines laid out to be read: `edgerush tap` without `--json`.

use crate::hide::hidden;
use crate::line::{Ended, Word};
use serde_json::Value;
use std::fmt::Write as _;

/// `line`, one a data plane answered a tap with, as text for a terminal: several lines for
/// a request, one for a [`Word`]. None for a line that is neither, or a word with nothing
/// to say.
///
/// What a client or a backend sent is in it, so nothing in it can move a terminal's cursor,
/// colour it or turn its writing round: such characters are written as escapes.
#[must_use]
pub fn text(line: &str) -> Option<String> {
    let read: Value = serde_json::from_str(line).ok()?;
    if read.get("tap").is_some() {
        return word(&serde_json::from_value(read).ok()?);
    }
    read.get("kind")?;
    Some(request(&read))
}

fn word(word: &Word) -> Option<String> {
    let said = match word {
        Word::Started { route_unknown } => {
            if !route_unknown {
                return None;
            }
            "no route of that name is in the running config: waiting for one".to_owned()
        }
        Word::Refused { why } => format!("refused: {}", plain(why)),
        Word::Skipped {
            over_rate,
            no_room,
            slow,
        } => {
            let whys: Vec<String> = [
                (
                    *over_rate,
                    "over the most shown a second (--max-per-second)",
                ),
                (*no_room, "with no room to keep their headers"),
                (*slow, "as this terminal was slow to take them"),
            ]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, why)| format!("{count} {why}"))
            .collect();
            if whys.is_empty() {
                return None;
            }
            format!("not shown: {}", whys.join(", "))
        }
        Word::Ended { why: Ended::Time } => {
            "ended: its time was up (--for makes it longer)".to_owned()
        }
        Word::Ended {
            why: Ended::Stopping,
        } => "ended: the data plane is stopping".to_owned(),
    };
    Some(format!("-- {said}\n"))
}

fn request(read: &Value) -> String {
    let string = |key: &str| read.get(key).and_then(Value::as_str).map(plain);
    let number = |key: &str| read.get(key).and_then(Value::as_u64);
    let mut out = String::new();
    // 2026-12-26T14:03:22.417Z: the day is the reader's own.
    let time = string("time").unwrap_or_default();
    out.push_str(time.get(11..23).unwrap_or(&time));
    out.push_str("  ");
    match read.get("kind").and_then(Value::as_str) {
        Some("websocket_open") => out.push_str("WebSocket opened  "),
        Some("websocket_close") => out.push_str("WebSocket closed  "),
        _ => {}
    }
    if let Some(method) = string("method") {
        let host = string("host").unwrap_or_default();
        let path = string("path").unwrap_or_default();
        let _ = write!(out, "{method} {host}{path}  ");
    }
    match number("status") {
        Some(status) => {
            let _ = write!(out, "{status}");
        }
        None => out.push_str("no answer"),
    }
    if let Some(reason) = string("reason") {
        let _ = write!(out, " {reason}");
    }
    if let Some(took) = read.get("duration_ms").filter(|took| took.is_number()) {
        let _ = write!(out, "  {took} ms");
    }
    out.push('\n');

    let mut said = Vec::new();
    match (string("route"), number("rule")) {
        (Some(route), Some(rule)) => said.push(format!("route {route} rule {rule}")),
        (Some(route), None) => said.push(format!("route {route}")),
        _ => said.push("no route".to_owned()),
    }
    for (key, name) in [("listener", "listener"), ("client", "client")] {
        if let Some(value) = string(key) {
            said.push(format!("{name} {value}"));
        }
    }
    if let Some(protocol) = string("protocol") {
        said.push(format!("HTTP/{protocol}"));
    }
    row(&mut out, &said);

    let mut said = Vec::new();
    if let Some(upstream) = string("upstream") {
        said.push(format!("upstream {upstream}"));
    }
    if let Some(endpoint) = string("endpoint") {
        said.push(format!("endpoint {endpoint}"));
    }
    if let Some(tries) = number("tries").filter(|tries| *tries > 1) {
        said.push(format!("{tries} tries"));
    }
    if let Some(took) = read.get("upstream_ms").filter(|took| took.is_number()) {
        said.push(format!("answered in {took} ms"));
    }
    row(&mut out, &said);

    let mut said = Vec::new();
    for (key, name) in [
        ("id", "id"),
        ("auth.principal", "principal"),
        ("auth.api_key", "API key"),
        ("auth.user", "user"),
        ("auth.certificate", "certificate"),
        ("compression", "compression"),
    ] {
        if let Some(value) = string(key) {
            said.push(format!("{name} {value}"));
        }
    }
    for (key, name) in [
        ("grpc_status", "gRPC status"),
        ("bytes_in", "bytes in"),
        ("bytes_out", "bytes out"),
    ] {
        if let Some(value) = number(key) {
            said.push(format!("{name} {value}"));
        }
    }
    row(&mut out, &said);

    for (key, mark) in [("request_headers", '>'), ("response_headers", '<')] {
        for field in read
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = field
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let _ = write!(out, "  {mark} {}: ", plain(name));
            match field.get("value").and_then(Value::as_str) {
                Some(value) => out.push_str(&plain(value)),
                None => {
                    let bytes = field.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                    hidden(&mut out, usize::try_from(bytes).unwrap_or(usize::MAX));
                }
            }
            out.push('\n');
        }
    }
    out
}

fn row(out: &mut String, said: &[String]) {
    if !said.is_empty() {
        let _ = writeln!(out, "  {}", said.join("   "));
    }
}

/// `text` with the characters that act on a terminal, or on the order it is read in,
/// written as escapes.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let turns = matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || turns {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hide::listed;
    use crate::{Ask, line};
    use edgerush_telemetry::access_log::{Kind, Protocol, Record};
    use proptest::prelude::*;

    #[test]
    fn a_refused_request_is_laid_out_to_be_read() {
        let (_, hiding) = Ask::default().checked().unwrap();
        let path = hiding.target("/files/7?page=2");
        let record = Record {
            time_ms: 1_798_293_802_417,
            listener: "web",
            client: Some([203, 0, 113, 9].into()),
            protocol: Some(Protocol::Http2),
            method: Some("GET"),
            host: Some("shop.example.com"),
            path: Some(&path),
            status: Some(401),
            reason: Some("auth_expired"),
            route: Some("httproute/shop/files/web"),
            rule: Some(0),
            duration_us: Some(412),
            ..Record::default()
        };
        let (mut request, mut response) = (Vec::new(), Vec::new());
        listed(
            &hiding,
            &mut request,
            [
                ("authorization", &b"Bearer eyJ"[..]),
                ("accept", &b"application/json"[..]),
            ],
            |_| false,
        );
        listed(
            &hiding,
            &mut response,
            [("content-type", &b"text/plain"[..])],
            |_| false,
        );
        let mut out = Vec::new();
        line(&mut out, &record, Some(&request), Some(&response));
        assert_eq!(
            text(std::str::from_utf8(&out).unwrap()).unwrap(),
            "\
14:03:22.417  GET shop.example.com/files/7?page=<hidden, 1 byte>  401 auth_expired  0.412 ms
  route httproute/shop/files/web rule 0   listener web   client 203.0.113.9   HTTP/2
  > authorization: <hidden, 10 bytes>
  > accept: application/json
  < content-type: text/plain
"
        );
    }

    #[test]
    fn a_request_served_says_where_it_went() {
        let record = Record {
            listener: "web",
            kind: Kind::WebSocketClose,
            method: Some("GET"),
            host: Some("a.example"),
            path: Some("/ws"),
            status: Some(101),
            route: Some("chat"),
            rule: Some(1),
            upstream: Some("chat"),
            endpoint: Some(([10, 0, 0, 7], 8080).into()),
            tries: Some(2),
            user: Some("ann"),
            bytes_in: Some(5),
            bytes_out: Some(6),
            upstream_us: Some(1500),
            ..Record::default()
        };
        let mut out = Vec::new();
        line(&mut out, &record, None, None);
        assert_eq!(
            text(std::str::from_utf8(&out).unwrap()).unwrap(),
            "\
00:00:00.000  WebSocket closed  GET a.example/ws  101
  route chat rule 1   listener web
  upstream chat   endpoint 10.0.0.7:8080   2 tries   answered in 1.5 ms
  user ann   bytes in 5   bytes out 6
"
        );
    }

    #[test]
    fn a_request_with_no_route_and_no_answer_says_so() {
        let record = Record {
            listener: "web",
            reason: Some("client_closed"),
            ..Record::default()
        };
        let mut out = Vec::new();
        record.write(&mut out);
        assert_eq!(
            text(std::str::from_utf8(&out).unwrap()).unwrap(),
            "00:00:00.000  no answer client_closed\n  no route   listener web\n"
        );
    }

    #[test]
    fn a_word_is_a_line_and_one_with_nothing_to_say_is_none() {
        let said = |word: &Word| text(&serde_json::to_string(word).unwrap());
        assert_eq!(
            said(&Word::Started {
                route_unknown: false
            }),
            None
        );
        assert_eq!(
            said(&Word::Skipped {
                over_rate: 0,
                no_room: 0,
                slow: 0
            }),
            None
        );
        assert_eq!(
            said(&Word::Skipped {
                over_rate: 12,
                no_room: 0,
                slow: 3
            })
            .unwrap(),
            "-- not shown: 12 over the most shown a second (--max-per-second), 3 as this terminal was slow to take them\n"
        );
        assert_eq!(
            said(&Word::Ended { why: Ended::Time }).unwrap(),
            "-- ended: its time was up (--for makes it longer)\n"
        );
        for not in ["", "{}", "[]", "nonsense", r#"{"tap":"unheard_of"}"#] {
            assert_eq!(text(not), None, "{not}");
        }
    }

    #[test]
    fn what_acts_on_a_terminal_is_written_as_an_escape() {
        assert_eq!(plain("a\u{1b}[2Jb\nc\u{9b}d"), r"a\u{1b}[2Jb\nc\u{9b}d");
        assert_eq!(plain("a\u{202e}b\u{2066}"), r"a\u{202e}b\u{2066}");
        assert_eq!(plain("é 語 <hidden>"), "é 語 <hidden>");
    }

    proptest! {
        /// Nothing a client or a backend sent acts on the terminal it is shown in, or adds a
        /// line of its own.
        #[test]
        fn nothing_sent_acts_on_a_terminal(
            sent in "[\\x00-\\x7f\\u{80}-\\u{9f}\\u{200e}\\u{2028}-\\u{202e}\\u{2066}-\\u{2069}é]{0,12}",
        ) {
            let record = Record {
                listener: "web",
                method: Some("GET"),
                host: Some(&sent),
                path: Some(&sent),
                user: Some(&sent),
                ..Record::default()
            };
            let mut headers = Vec::new();
            listed(&crate::Hiding::default(),
                &mut headers,
                [("server", sent.as_bytes()), (&*sent, b"a")],
                |_| false,
            );
            let mut out = Vec::new();
            line(&mut out, &record, Some(&headers), None);
            let laid = text(std::str::from_utf8(&out).unwrap()).unwrap();
            prop_assert!(laid.chars().all(|c| c == '\n' || !c.is_control()));
            let turns = laid.contains(['\u{202e}', '\u{2066}']);
            prop_assert!(!turns, "{laid}");
            // The first line, where it was routed, what else is known of it and two headers.
            prop_assert_eq!(laid.lines().count(), 5);
        }
    }
}
