//! How a data plane traces its requests (08 §3 in the docs): where the spans of the sampled
//! ones go, and which are sampled.

use crate::compile::{ConfigError, Object, Place, Problem};
use crate::route::Fraction;
use crate::{Config, Share, UpstreamId, UpstreamProtocol};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Every request of the `http` and `https` listeners traced: each goes upstream with a
/// `traceparent` (W3C Trace Context) that says whether it is sampled, and those that are
/// have their spans sent to a collector. Left out, none is, and `traceparent` goes through
/// as any header does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Tracing {
    /// The upstream that is the collector, sent spans by OpenTelemetry's protocol over gRPC
    /// (OTLP), and so spoken to in HTTP/2.
    pub collector: String,
    /// The name the gateway goes by in its traces, OpenTelemetry's `service.name`.
    pub service_name: String,
    /// The share of new traces sampled: of the requests that come with no trace of their
    /// own, and of all of them where `parents` is `ignored`. None is a numerator of 0. It
    /// decides for more than the gateway: a service behind it that does as its caller's
    /// `traceparent` says, as OpenTelemetry's SDKs do unless told otherwise, records the
    /// requests sampled here and no others, whatever rate of its own it has.
    pub sampling_rate: Fraction,
    /// What is made of a caller's word, in the `traceparent` its request came with, on
    /// whether its trace is sampled.
    pub parents: Parents,
}

/// What a data plane makes of its callers' sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Parents {
    /// Nothing: `sampling_rate` decides for every request. The caller's trace goes on all
    /// the same.
    Ignored,
    /// A trace its caller does not sample is not sampled, and of those it does, this share
    /// is: `{ numerator: 1, denominator: 1 }` for all. Any client can say its trace is
    /// sampled, so a gateway that serves the internet may want fewer, or `ignored`.
    Obeyed(Fraction),
}

/// How a data plane traces its requests, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTracing {
    /// The collector.
    pub collector: UpstreamId,
    /// OpenTelemetry's `service.name`.
    pub service_name: String,
    /// The share of new traces sampled.
    new: Share,
    /// The share sampled of the traces their callers sample; none where callers are not
    /// asked.
    sampled_parents: Option<Share>,
}

impl CompiledTracing {
    /// Whether a request is sampled: one whose caller says, in `parent`, whether its trace
    /// is, or one that came with none. `random` is uniform over `u64`, and drawn for it: a
    /// trace's own ID will not do, since a client picks it, and could pick only those that
    /// are sampled.
    #[must_use]
    pub fn samples(&self, parent: Option<bool>, random: u64) -> bool {
        match (parent, self.sampled_parents) {
            (Some(false), Some(_)) => false,
            (Some(true), Some(share)) => share.takes(random),
            (None, _) | (Some(_), None) => self.new.takes(random),
        }
    }
}

/// `config`'s tracing, checked; none if it says nothing of it, or if what it says is
/// refused, which is then among `errors`.
pub(crate) fn tracing(
    config: &Config,
    upstream_ids: &BTreeMap<&str, UpstreamId>,
    errors: &mut Vec<ConfigError>,
) -> Option<CompiledTracing> {
    let stated = config.tracing.as_ref()?;
    let place = Place::of(Object::Tracing);
    let mut refuse = |problem| errors.push(place.problem(problem));

    let collector = upstream_ids.get(stated.collector.as_str()).copied();
    let name = || stated.collector.clone();
    match config.upstreams.get(&stated.collector) {
        None => refuse(Problem::UnknownUpstream(name())),
        // As for any upstream requests go to: a connection of many requests has no one
        // client for a PROXY header to name (20 §2).
        Some(upstream) if upstream.proxy_protocol.is_some() => {
            refuse(Problem::ProxyProtocolToHttp(name()));
        }
        Some(upstream) if upstream.protocol != UpstreamProtocol::Http2 => {
            refuse(Problem::CollectorNeedsHttp2(name()));
        }
        Some(_) => {}
    }
    if stated.service_name.is_empty() {
        refuse(Problem::ServiceNameEmpty);
    }
    let mut share = |of: &'static str, fraction: Fraction| {
        let share = Share::of(fraction);
        if share.is_none() {
            refuse(Problem::SamplingShare {
                of,
                numerator: fraction.numerator,
                denominator: fraction.denominator,
            });
        }
        share
    };
    let new = share("sampling_rate", stated.sampling_rate);
    let sampled_parents = match stated.parents {
        Parents::Ignored => Some(None),
        Parents::Obeyed(fraction) => share("parents.obeyed", fraction).map(Some),
    };
    Some(CompiledTracing {
        collector: collector?,
        service_name: stated.service_name.clone(),
        new: new?,
        sampled_parents: sampled_parents?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile;
    use proptest::prelude::*;

    /// A config that traces to `otel` as `tracing` says, `otel` an upstream of `upstream`.
    fn config(tracing: &str, upstream: &str) -> Config {
        let yaml = format!(
            r#"
listeners:
  web: {{ address: "[::]:8080", protocol: http, proxy_protocol: off, forwarding: {{ trusted_proxies: [], trusted_only_headers: [] }}, request_id: generate }}
routes: []
upstreams:
  otel: {{ load_balancer: p2c, endpoints: {{ listed: ["127.0.0.1:4317"] }}, {upstream} }}
tracing: {tracing}
"#
        );
        serde_saphyr::from_str(&yaml).unwrap()
    }

    const HTTP2: &str = "protocol: http2";

    fn problems(config: &Config) -> Vec<Problem> {
        compile(config)
            .unwrap_err()
            .into_iter()
            .map(|error| {
                assert_eq!(error.place, Place::of(Object::Tracing), "{error}");
                error.problem
            })
            .collect()
    }

    fn stated(rate: &str, parents: &str) -> String {
        format!(
            "{{ collector: otel, service_name: shop.web, sampling_rate: {rate}, parents: {parents} }}"
        )
    }

    const HALF: &str = "{ numerator: 1, denominator: 2 }";
    const ALL: &str = "{ numerator: 1, denominator: 1 }";
    const NONE: &str = "{ numerator: 0, denominator: 1 }";

    fn traced(rate: &str, parents: &str) -> CompiledTracing {
        let config = config(&stated(rate, parents), HTTP2);
        compile(&config).unwrap().tracing().unwrap().clone()
    }

    fn obeyed(share: &str) -> String {
        format!("{{ obeyed: {share} }}")
    }

    #[test]
    fn a_config_that_says_nothing_of_it_traces_nothing() {
        let mut config = config(&stated(ALL, "ignored"), HTTP2);
        config.tracing = None;
        assert_eq!(compile(&config).unwrap().tracing(), None);
    }

    #[test]
    fn a_config_that_traces_names_its_collector() {
        let compiled = compile(&config(&stated(HALF, "ignored"), HTTP2)).unwrap();
        let tracing = compiled.tracing().unwrap();
        assert_eq!(compiled.upstream(tracing.collector).unwrap().name, "otel");
        assert_eq!(tracing.service_name, "shop.web");
    }

    #[test]
    fn a_rule_of_one_path_names_its_requests_by_it() {
        let named = |tracing: bool, matches: &str| {
            let mut config = config(&stated(ALL, "ignored"), HTTP2);
            if !tracing {
                config.tracing = None;
            }
            let route = format!(
                r#"{{ name: r, listeners: [web], hostnames: [{{ name: "*", falls_through: true }}], rules: [{{ matches: {matches}, forward: {{ backends: [{{ upstream: otel, weight: 1 }}] }} }}] }}"#
            );
            config.routes.push(serde_saphyr::from_str(&route).unwrap());
            let compiled = compile(&config).unwrap();
            let rule = compiled.rule(crate::RuleId { route: 0, rule: 0 }).unwrap();
            rule.path.as_deref().map(str::to_owned)
        };
        for (matches, path) in [
            ("[{ path: { prefix: /a } }]", Some("/a")),
            (
                "[{ path: { exact: /a } }, { path: { prefix: /a }, method: GET }]",
                Some("/a"),
            ),
            ("[{ path: { regex: '/a/[0-9]+' } }]", Some("/a/[0-9]+")),
            // Which of the two took a request is not known.
            ("[{ path: { prefix: /a } }, { path: { prefix: /b } }]", None),
            (
                "[{ grpc: { service: shop.Cart, method: Add } }]",
                Some("/shop.Cart/Add"),
            ),
            ("[{ grpc: { service: shop.Cart } }]", Some("/shop.Cart")),
            ("[{ grpc: { method: Add } }]", Some("/*/Add")),
        ] {
            assert_eq!(named(true, matches).as_deref(), path, "{matches}");
        }
        // A config that does not trace keeps nothing for it.
        assert_eq!(named(false, "[{ path: { prefix: /a } }]"), None);
    }

    #[test]
    fn a_callers_word_is_taken_as_the_config_says() {
        // Out of every two drawn, 0 is sampled and 1 is not.
        for (rate, parents, parent, random, sampled) in [
            // No caller's word: our own rate.
            (HALF, obeyed(ALL), None, 0, true),
            (HALF, obeyed(ALL), None, 1, false),
            // Obeyed, whatever our own rate.
            (NONE, obeyed(ALL), Some(true), 1, true),
            (ALL, obeyed(ALL), Some(false), 0, false),
            // Its yes held to a share; its no is no all the same.
            (NONE, obeyed(HALF), Some(true), 0, true),
            (ALL, obeyed(HALF), Some(true), 1, false),
            (ALL, obeyed(HALF), Some(false), 0, false),
            (ALL, obeyed(NONE), Some(true), 0, false),
            // Ignored: our own rate, either way.
            (HALF, "ignored".into(), Some(true), 1, false),
            (HALF, "ignored".into(), Some(false), 0, true),
        ] {
            let tracing = traced(rate, &parents);
            assert_eq!(
                tracing.samples(parent, random),
                sampled,
                "{rate}, {parents}, {parent:?}, {random}"
            );
        }
    }

    #[test]
    fn a_collector_is_an_upstream_that_grpc_can_be_sent_to() {
        let refused = |upstream: &str| problems(&config(&stated(ALL, "ignored"), upstream));
        assert_eq!(
            refused("protocol: http1"),
            [Problem::CollectorNeedsHttp2("otel".into())]
        );
        assert_eq!(
            refused("protocol: http2, proxy_protocol: v2"),
            [Problem::ProxyProtocolToHttp("otel".into())]
        );
        let elsewhere = stated(ALL, "ignored").replace("otel", "jaeger");
        assert_eq!(
            problems(&config(&elsewhere, HTTP2)),
            [Problem::UnknownUpstream("jaeger".into())]
        );
    }

    #[test]
    fn everything_wrong_with_it_is_said_at_once() {
        let more = "{ numerator: 3, denominator: 2 }";
        let of_none = "{ numerator: 0, denominator: 0 }";
        let wrong = stated(more, &obeyed(of_none)).replace("shop.web", "''");
        assert_eq!(
            problems(&config(&wrong, "protocol: http1")),
            [
                Problem::CollectorNeedsHttp2("otel".into()),
                Problem::ServiceNameEmpty,
                Problem::SamplingShare {
                    of: "sampling_rate",
                    numerator: 3,
                    denominator: 2
                },
                Problem::SamplingShare {
                    of: "parents.obeyed",
                    numerator: 0,
                    denominator: 0
                },
            ]
        );
    }

    #[test]
    fn nothing_that_decides_is_left_to_be_guessed() {
        let whole = [
            "collector: otel\n",
            "service_name: shop.web\n",
            "sampling_rate: { numerator: 1, denominator: 1 }\n",
            "parents: ignored\n",
        ];
        let read = |parts: &[&str]| serde_saphyr::from_str::<Tracing>(&parts.concat());
        assert!(read(&whole).is_ok());
        for left_out in whole {
            let rest = whole.map(|part| if part == left_out { "" } else { part });
            let error = read(&rest).unwrap_err().to_string();
            let name = left_out.split(':').next().unwrap();
            assert!(error.contains(name), "{error}");
        }
    }

    proptest! {
        #[test]
        fn a_share_takes_that_many_of_every_run_of_its_denominator(
            (denominator, numerator) in (1_u32..50).prop_flat_map(|of| (Just(of), 0..=of)),
            from in 0_u64..1_000,
        ) {
            let share = Share::of(Fraction { numerator, denominator }).unwrap();
            let taken = (from..from + u64::from(denominator))
                .filter(|&random| share.takes(random))
                .count();
            prop_assert_eq!(taken, numerator as usize);
        }
    }
}
