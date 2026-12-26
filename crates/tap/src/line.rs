//! The lines a data plane answers a tap with: one a request, and a [`Word`] of its own now
//! and then.

use edgerush_telemetry::access_log::Record;
use serde::{Deserialize, Serialize};

/// Appends a request's line: its access-log record, and its headers as [`crate::Hiding`]
/// wrote them, the request's as it came and its answer's as it went, each absent where
/// there were none to keep. `record.path` is to be hidden already
/// ([`crate::Hiding::target`]).
pub fn line(
    out: &mut Vec<u8>,
    record: &Record<'_>,
    request: Option<&[u8]>,
    response: Option<&[u8]>,
) {
    record.write_with(out, |out| {
        for (key, headers) in [
            (&b",\"request_headers\":"[..], request),
            (&b",\"response_headers\":"[..], response),
        ] {
            if let Some(headers) = headers {
                out.extend_from_slice(key);
                out.extend_from_slice(headers);
            }
        }
    });
}

/// What a data plane says to a tap that is no request, told from one by its key, `tap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tap", rename_all = "snake_case")]
pub enum Word {
    /// The tap has begun.
    Started {
        /// Whether its route is none of the running config's: it is waited for.
        route_unknown: bool,
    },
    /// The tap cannot be had, and why.
    Refused {
        /// In words.
        why: String,
    },
    /// Requests that were taken and are not shown, since this was last said.
    Skipped {
        /// Past the most shown a second.
        over_rate: u64,
        /// With no room to keep their headers while they were served.
        no_room: u64,
        /// With no room for their lines, the watcher being slow to read them.
        slow: u64,
    },
    /// The tap is over.
    Ended {
        /// Why.
        why: Ended,
    },
}

/// Why a tap ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    /// It went on for as long as it was asked to.
    Time,
    /// The data plane is stopping.
    Stopping,
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgerush_telemetry::access_log::Kind;

    #[test]
    fn a_requests_line_is_its_record_and_its_headers() {
        let record = Record {
            time_ms: 1_000,
            kind: Kind::Request,
            listener: "web",
            path: Some("/a"),
            status: Some(200),
            ..Record::default()
        };
        let mut alone = Vec::new();
        record.write(&mut alone);
        let mut out = Vec::new();
        line(&mut out, &record, None, None);
        assert_eq!(out, alone);

        let mut out = Vec::new();
        line(
            &mut out,
            &record,
            Some(br#"[{"name":"via","value":"a"}]"#),
            Some(b"[]"),
        );
        assert!(out.ends_with(b"}\n") && out.iter().filter(|byte| **byte == b'\n').count() == 1);
        let read: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(read["path"], "/a");
        assert_eq!(read["request_headers"][0]["value"], "a");
        assert_eq!(read["response_headers"], serde_json::json!([]));
    }

    #[test]
    fn a_word_is_read_back_as_it_was_written() {
        for (word, written) in [
            (
                Word::Started {
                    route_unknown: true,
                },
                r#"{"tap":"started","route_unknown":true}"#,
            ),
            (
                Word::Skipped {
                    over_rate: 3,
                    no_room: 0,
                    slow: 1,
                },
                r#"{"tap":"skipped","over_rate":3,"no_room":0,"slow":1}"#,
            ),
            (
                Word::Ended { why: Ended::Time },
                r#"{"tap":"ended","why":"time"}"#,
            ),
            (
                Word::Refused {
                    why: "four taps".to_owned(),
                },
                r#"{"tap":"refused","why":"four taps"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&word).unwrap(), written);
            assert_eq!(serde_json::from_str::<Word>(written).unwrap(), word);
        }
    }
}
