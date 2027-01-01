//! `dns.dialTag`: the DNS outbound the core asks for the names it dials
//! itself. This core adds it; Xray-core has no such field.

use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity};

/// A direct outbound and the DNS outbound `names` with `settings`.
fn config(dial_tag: Value, settings: Value) -> String {
    json!({
        "dns": {"dialTag": dial_tag},
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "names", "protocol": "dns", "settings": settings}
        ]
    })
    .to_string()
}

fn own() -> Value {
    json!({"rewriteAddress": "192.0.2.53", "rewritePort": 53, "rewriteFallbacks": ["1.1.1.1"]})
}

fn refusal(raw: &str) -> (String, String) {
    let error = parse_xray_json(raw).expect_err(&format!("{raw} should be refused"));
    error
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .map(|diagnostic| {
            (
                diagnostic.path.clone().unwrap_or_default(),
                diagnostic.message.clone(),
            )
        })
        .expect("an error")
}

#[test]
fn a_dns_outbound_with_servers_of_its_own_is_taken() {
    let dial_tag = |tag: Value| {
        let raw = config(tag, own());
        let parsed = parse_xray_json(&raw).unwrap_or_else(|error| panic!("{raw}: {error:?}"));
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        parsed.config.dns.dial_tag
    };
    assert_eq!(dial_tag(json!("names")), Some("names".to_owned()));
    assert_eq!(dial_tag(json!("")), None);
    assert_eq!(dial_tag(json!(null)), None);
}

#[test]
fn what_cannot_be_asked_is_refused() {
    for (tag, settings, why) in [
        (json!("missing"), own(), "no such outbound"),
        (json!("direct"), own(), "no DNS outbound"),
        (json!(5), own(), "no tag"),
        // Nobody asked these questions, so there is no address they were
        // meant for.
        (json!("names"), json!({}), "no server"),
        (
            json!("names"),
            json!({"rewriteAddress": "192.0.2.53"}),
            "no port",
        ),
        (json!("names"), json!({"rewritePort": 53}), "no address"),
        (
            json!("names"),
            json!({"rewriteAddress": "dns.example", "rewritePort": 53}),
            "a name would need a lookup itself",
        ),
    ] {
        let (path, message) = refusal(&config(tag, settings));
        assert_eq!(path, "$.dns.dialTag", "{why}: {message}");
    }
}
