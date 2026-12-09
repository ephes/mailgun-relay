//! Route tests: the Rust counterparts of `tests/test_messages_endpoint.py`
//! (without SMTP) and `tests/test_body_limit.py`, the decision order of
//! PLAN.md 2.3 with multi-fault cases, both encodings, and the client shapes
//! of production. The submitter records the built message.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::{HeaderMap, Request};
use base64::Engine;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use super::*;
use crate::config::Settings;
use crate::http::{AppState, router};
use crate::smtp::tests::fake_smtp::FakeSmtp;
use crate::smtp::tests::{PKI, submitter as smtp_submitter};

const HOMEPAGE_TOKEN: &str = "homepage-token-secret";
const PODCAST_TOKEN: &str = "podcast-token-secret";
const RECORDER_TOKEN: &str = "recorder-token-secret";
const SMTP_PASSWORD: &str = "not-a-real-password";

/// Records each submission and answers with the configured outcome.
pub struct Recorder {
    pub calls: Mutex<Vec<BuiltMessage>>,
    pub outcome: Mutex<Result<Vec<Refusal>, SubmitError>>,
}

struct Shared(Arc<Recorder>);

impl Submitter for Shared {
    fn submit(&self, message: BuiltMessage) -> Submission<'_> {
        self.0.calls.lock().unwrap().push(message);
        let outcome = self.0.outcome.lock().unwrap().clone();
        Box::pin(async move { outcome })
    }
}

fn token(label: &str, token: &str, mailgun: &str, from: &str, addresses: &[&str]) -> TokenPolicy {
    let set = |values: &[&str]| {
        values
            .iter()
            .map(|v| (*v).to_owned())
            .collect::<BTreeSet<_>>()
    };
    TokenPolicy {
        label: label.to_owned(),
        token_sha256: Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        mailgun_domains: set(&[mailgun]),
        allowed_from_domains: set(&[from]),
        allowed_from_addresses: (!addresses.is_empty()).then(|| set(addresses)),
    }
}

/// `tests/conftest.py`: its two tokens plus the recorder's domain-only one.
fn tokens() -> Vec<TokenPolicy> {
    vec![
        token(
            "homepage-staging",
            HOMEPAGE_TOKEN,
            "mg.wersdoerfer.de",
            "wersdoerfer.de",
            &["jochen-homepage@wersdoerfer.de"],
        ),
        token(
            "python-podcast-staging",
            PODCAST_TOKEN,
            "mg.python-podcast.de",
            "mg.python-podcast.de",
            &["noreply@mg.python-podcast.de"],
        ),
        token(
            "recorder",
            RECORDER_TOKEN,
            "mg.wersdoerfer.de",
            "wersdoerfer.de",
            &[],
        ),
    ]
}

/// The settings of `tests/conftest.py`.
fn settings() -> Settings {
    Settings {
        public_host: "mailgun.home.xn--wersdrfer-47a.de".to_owned(),
        envelope_sender: "mailgun-relay@xn--wersdrfer-47a.de".to_owned(),
        max_body_bytes: 1_048_576,
        max_attachments: 3,
        max_attachment_bytes: 524_288,
        max_recipients: 10,
        max_header_value_length: 998,
        ..Settings::from_env([]).unwrap()
    }
}

/// A relay with the test tokens, a capturing logger and a recorder that
/// accepts every message.
pub fn relay(settings: Settings) -> (Arc<Relay>, Arc<Recorder>, &'static Mutex<Vec<String>>) {
    let (logger, lines) = Logger::capturing(Level::Info);
    let recorder = Arc::new(Recorder {
        calls: Mutex::new(Vec::new()),
        outcome: Mutex::new(Ok(Vec::new())),
    });
    let relay = Relay::new(
        settings,
        tokens(),
        logger,
        Box::new(Shared(Arc::clone(&recorder))),
    );
    (Arc::new(relay), recorder, lines)
}

#[derive(Clone)]
struct Harness {
    relay: Arc<Relay>,
    recorder: Arc<Recorder>,
    logs: &'static Mutex<Vec<String>>,
}

impl Harness {
    fn new() -> Self {
        Self::with(settings())
    }

    /// A relay with another submitter, which gets the capturing logger.
    fn with_submitter(settings: Settings, make: impl FnOnce(Logger) -> Box<dyn Submitter>) -> Self {
        let (logger, logs) = Logger::capturing(Level::Info);
        let relay = Relay::new(settings, tokens(), logger.clone(), make(logger));
        Harness {
            relay: Arc::new(relay),
            recorder: relay_recorder(),
            logs,
        }
    }

    async fn health(&self) -> Reply {
        let request = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        self.send(request).await
    }

    fn with(settings: Settings) -> Self {
        let (relay, recorder, logs) = relay(settings);
        Harness {
            relay,
            recorder,
            logs,
        }
    }

    fn records(&self, event: &str) -> Vec<Json> {
        self.logs
            .lock()
            .unwrap()
            .iter()
            .map(|line| serde_json::from_str::<Json>(line).unwrap())
            .filter(|record| record["event"] == event)
            .collect()
    }

    async fn send(&self, request: Request<Body>) -> Reply {
        Self::send_to(Arc::clone(&self.relay), request).await
    }

    async fn send_to(relay: Arc<Relay>, request: Request<Body>) -> Reply {
        let state = Arc::new(AppState { relay });
        let response = router(state).oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let json = serde_json::from_slice(&body).unwrap_or(Json::Null);
        Reply {
            status,
            headers,
            json,
        }
    }

    async fn post(&self, auth: Option<&str>, domain: &str, body: Encoded) -> Reply {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/v3/{domain}/messages"))
            .header("content-length", body.body.len());
        if let Some(content_type) = &body.content_type {
            request = request.header("content-type", content_type);
        }
        if let Some(auth) = auth {
            request = request.header("authorization", auth);
        }
        self.send(request.body(Body::from(body.body)).unwrap())
            .await
    }

    /// The homepage token on its path.
    async fn homepage(&self, body: Encoded) -> Reply {
        self.post(
            Some(&basic("api", HOMEPAGE_TOKEN)),
            "mg.wersdoerfer.de",
            body,
        )
        .await
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    json: Json,
}

impl Reply {
    fn status(&self) -> u16 {
        self.status.as_u16()
    }
}

fn basic(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Encoding {
    Urlencoded,
    Multipart,
}

const ENCODINGS: [Encoding; 2] = [Encoding::Urlencoded, Encoding::Multipart];

struct Encoded {
    content_type: Option<String>,
    body: Vec<u8>,
}

/// Form fields in order.
type Fields<'a> = Vec<(&'a str, &'a str)>;

/// `(field, filename, content type, data)`.
type File<'a> = (&'a str, &'a str, &'a str, &'a [u8]);

/// `urllib.parse.urlencode` (`quote_plus`).
fn urlencode(fields: &[(&str, &str)]) -> Vec<u8> {
    let quote = |text: &str| -> String {
        text.bytes()
            .map(|b| match b {
                b' ' => "+".to_owned(),
                b if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) => char::from(b).to_string(),
                b => format!("%{b:02X}"),
            })
            .collect()
    };
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", quote(k), quote(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

/// A multipart body as `requests` and Go's `mime/multipart` write it.
fn multipart(fields: &[(&str, &str)], files: &[File<'_>]) -> Encoded {
    let boundary = "relay-test-boundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    for (name, filename, content_type, data) in files {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; \
                 filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Encoded {
        content_type: Some(format!("multipart/form-data; boundary={boundary}")),
        body,
    }
}

fn encode(encoding: Encoding, fields: &[(&str, &str)]) -> Encoded {
    match encoding {
        Encoding::Urlencoded => Encoded {
            content_type: Some("application/x-www-form-urlencoded".to_owned()),
            body: urlencode(fields),
        },
        Encoding::Multipart => multipart(fields, &[]),
    }
}

const MINIMUM: [(&str, &str); 4] = [
    ("from", "Jochen <jochen-homepage@wersdoerfer.de>"),
    ("to", "admin@wersdoerfer.de"),
    ("subject", "hi"),
    ("text", "hello"),
];

/// The minimum form with `extra` fields appended.
fn with<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    MINIMUM
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// The minimum form without the named fields, then `extra`.
fn without<'a>(names: &[&str], extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    MINIMUM
        .iter()
        .copied()
        .filter(|(name, _)| !names.contains(name))
        .chain(extra.iter().copied())
        .collect()
}

fn assert_queued(reply: &Reply) {
    assert_eq!(reply.status(), 200, "{}", reply.json);
    let object = reply.json.as_object().unwrap();
    assert_eq!(object.len(), 2, "{}", reply.json);
    let message = object["message"].as_str().unwrap();
    assert!(message.starts_with("Queued"), "{message}");
    assert!(!message.contains("Mailgun Magnificent API"));
    let id = object["id"].as_str().unwrap();
    assert!(
        id.starts_with('<') && id.ends_with("@mailgun.home.xn--wersdrfer-47a.de>"),
        "{id}"
    );
}

fn assert_error(reply: &Reply, status: u16) {
    assert_eq!(reply.status(), status, "{}", reply.json);
    let object = reply.json.as_object().unwrap();
    assert_eq!(object.len(), 1, "{}", reply.json);
    let message = object["message"].as_str().unwrap();
    assert!(!message.contains("Domain not found"), "{message}");
    assert_eq!(
        reply.headers.get("content-type").unwrap(),
        "application/json"
    );
}

#[tokio::test]
async fn happy_path_in_both_encodings() {
    for encoding in ENCODINGS {
        let h = Harness::new();
        let reply = h.homepage(encode(encoding, &MINIMUM)).await;
        assert_queued(&reply);
        let calls = h.recorder.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].envelope, ["admin@wersdoerfer.de"]);
        assert_eq!(reply.json["id"], calls[0].message_id.as_str());
        let records = h.records("request");
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record["logger"], "mailgun_relay.access");
        assert_eq!(record["level"], "INFO");
        assert_eq!(record["token_label"], "homepage-staging");
        assert_eq!(record["result"], "ok");
        assert_eq!(record["status_code"], 200);
        assert_eq!(record["recipient_count"], 1);
        assert_eq!(record["refused_count"], 0);
        assert_eq!(record["message_id"], reply.json["id"]);
        assert_eq!(record["from"], "Jochen <jochen-homepage@wersdoerfer.de>");
        assert_eq!(record["path_domain"], "mg.wersdoerfer.de");
        assert_eq!(record["error_class"], Json::Null);
        let keys: Vec<&str> = record
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for key in ["request_id", "duration_ms", "event", "ts", "refused_count"] {
            assert!(keys.contains(&key), "{key}");
        }
    }
}

#[tokio::test]
async fn authentication_failures_are_401_with_realm() {
    let cases = [
        None,
        Some(basic("api", "nope")),
        Some(basic("notapi", HOMEPAGE_TOKEN)),
        Some(format!("Bearer {HOMEPAGE_TOKEN}")),
    ];
    for auth in cases {
        let h = Harness::new();
        let reply = h
            .post(
                auth.as_deref(),
                "mg.wersdoerfer.de",
                encode(Encoding::Urlencoded, &MINIMUM),
            )
            .await;
        assert_error(&reply, 401);
        assert_eq!(reply.json["message"], "Unauthorized");
        assert_eq!(
            reply.headers.get("www-authenticate").unwrap(),
            "Basic realm=\"MG API\""
        );
        let record = &h.records("request")[0];
        assert_eq!(
            (
                &record["result"],
                &record["token_label"],
                &record["status_code"]
            ),
            (&json!("auth_error"), &json!("-"), &json!(401))
        );
        assert!(h.recorder.calls.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn policy_decisions() {
    let homepage = basic("api", HOMEPAGE_TOKEN);
    let podcast = basic("api", PODCAST_TOKEN);
    let podcast_form = [
        ("from", "Python Podcast <noreply@mg.python-podcast.de>"),
        ("to", "jochen-pythonpodcast@wersdoerfer.de"),
        ("subject", "ack"),
        ("text", "body"),
    ];
    let other_sender = without(
        &["from"],
        &[("from", "Someone <someone-else@wersdoerfer.de>")],
    );
    let other_domain = without(&["from"], &[("from", "x@evil.test")]);
    let cases: Vec<(&str, &str, Fields<'_>, u16, Option<&str>)> = vec![
        (&homepage, "mg.wersdoerfer.de", MINIMUM.to_vec(), 200, None),
        // Path domain not allowed, the parent domain included.
        (
            &homepage,
            "evil.test",
            MINIMUM.to_vec(),
            403,
            Some("token not allowed for path domain 'evil.test'"),
        ),
        (
            &homepage,
            "wersdoerfer.de",
            MINIMUM.to_vec(),
            403,
            Some("token not allowed for path domain 'wersdoerfer.de'"),
        ),
        (
            &homepage,
            "mg.python-podcast.de",
            podcast_form.to_vec(),
            403,
            Some("token not allowed for path domain 'mg.python-podcast.de'"),
        ),
        (
            &homepage,
            "mg.wersdoerfer.de",
            other_sender,
            403,
            Some("token not allowed for from address 'someone-else@wersdoerfer.de'"),
        ),
        (
            &homepage,
            "mg.wersdoerfer.de",
            other_domain,
            403,
            Some("token not allowed for from domain 'evil.test'"),
        ),
        (
            &podcast,
            "mg.python-podcast.de",
            podcast_form.to_vec(),
            200,
            None,
        ),
        // The path domain is normalised: case and IDN forms.
        (&homepage, "MG.Wersdoerfer.DE", MINIMUM.to_vec(), 200, None),
        // Invalid path domain: 400 at the policy step.
        (&homepage, "a..b", MINIMUM.to_vec(), 400, None),
    ];
    for (auth, domain, fields, status, message) in cases {
        for encoding in ENCODINGS {
            let h = Harness::new();
            let reply = h.post(Some(auth), domain, encode(encoding, &fields)).await;
            assert_eq!(reply.status(), status, "{domain} {fields:?} {}", reply.json);
            if let Some(message) = message {
                assert_eq!(reply.json["message"], message);
                assert_eq!(h.records("request")[0]["result"], "policy_error");
            }
        }
    }
}

/// One code point more than `MAX_HEADER_VALUE_LENGTH` (998).
static LONG_VALUE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "ü".repeat(999));

#[tokio::test]
async fn custom_header_name_limit_precedes_mime() {
    let h = Harness::new();
    let field = format!("h:X-{}", "a".repeat(74));
    let reply = h
        .homepage(encode(Encoding::Urlencoded, &with(&[(&field, "tag")])))
        .await;
    assert_eq!(reply.status(), 200, "{}", reply.json);
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);

    let over_limit = format!("{field}a");
    let reply = h
        .homepage(encode(Encoding::Urlencoded, &with(&[(&over_limit, "tag")])))
        .await;
    assert_eq!(reply.status(), 400);
    assert_eq!(h.records("request")[1]["error_class"], "HeaderTooLongError");
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn field_rules_are_400() {
    let bad_from_crlf = "jochen-homepage@wersdoerfer.de\nBcc: evil@wersdoerfer.de";
    let cases: Vec<Vec<(&str, &str)>> = vec![
        with(&[("o:tag", "x")]),
        with(&[("v:my-var", "x")]),
        with(&[("t:version", "x")]),
        with(&[("template", "x")]),
        with(&[("recipient-variables", "{}")]),
        with(&[("unknown", "x")]),
        with(&[("from", "Second <jochen-homepage@wersdoerfer.de>")]),
        without(&["from"], &[]),
        without(&["subject"], &[]),
        without(&["text"], &[]),
        with(&[("h:Bcc", "evil@x.com")]),
        with(&[("h:X Bad", "x")]),
        with(&[("h:X-Custom", "ok\nBcc: evil@x.com")]),
        with(&[("h:X-Foo\n", "x")]),
        with(&[("h:X-Long", &LONG_VALUE)]),
        without(&["subject"], &[("subject", &LONG_VALUE)]),
        without(&["subject"], &[("subject", "Hi\r\nBcc: evil@x.com")]),
        without(&["to"], &[]),
        without(&["from"], &[("from", "not-an-email")]),
        without(&["from"], &[("from", "bad@bad domain")]),
        without(&["from"], &[("from", bad_from_crlf)]),
        without(&["from"], &[("from", "jörg@wersdoerfer.de")]),
        without(&["to"], &[("to", "bad@bad domain")]),
        without(&["to"], &[("to", "a@x.de, b@x.de")]),
        with(&[("cc", "jörg@example.org")]),
        with(&[("bcc", "not-an-email")]),
        with(&[("h:Reply-To", "bad@bad domain")]),
        with(&[("h:Reply-To", "a@x.de"), ("h:reply-to", "b@x.de")]),
        with(&[("h:References", "<a@x>"), ("h:REFERENCES", "<b@x>")]),
        // D-1: an empty text without another body.
        without(&["text"], &[("text", "")]),
        without(&["text"], &[("html", "")]),
        without(&["text"], &[("text", ""), ("html", "")]),
    ];
    for fields in &cases {
        for encoding in ENCODINGS {
            let h = Harness::new();
            let reply = h.homepage(encode(encoding, fields)).await;
            assert_error(&reply, 400);
            let record = &h.records("request")[0];
            assert_eq!(record["result"], "bad_request", "{fields:?}");
            assert!(h.recorder.calls.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn accepted_variants() {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        // An empty subject is allowed; text="" next to html is dropped.
        without(&["subject"], &[("subject", "")]),
        without(&["text"], &[("text", ""), ("html", "<p>x</p>")]),
        with(&[("html", "")]),
        // Repeated recipients; Cc/Bcc; distinct custom headers.
        with(&[
            ("h:Reply-To", "\"Doe, Jane\" <jane@example.test>, b@x.de"),
            ("h:Auto-Submitted", "auto-generated"),
            ("h:X-Mailer", "a"),
            ("h:X-Other-Mailer", "b"),
        ]),
        without(&["subject"], &[("subject", "  [Django] ERROR\t  ")]),
    ];
    for fields in &cases {
        for encoding in ENCODINGS {
            let h = Harness::new();
            assert_queued(&h.homepage(encode(encoding, fields)).await);
        }
    }
}

#[tokio::test]
async fn envelope_order_and_deduplication() {
    let fields = with(&[
        ("to", "Other <Admin@Wersdoerfer.de>"),
        ("cc", "c@example.org"),
        ("bcc", "hidden@example.net"),
        ("bcc", "admin@wersdoerfer.de"),
        ("cc", "Jörg <joerg@wersdörfer.de>"),
    ]);
    let h = Harness::new();
    assert_queued(&h.homepage(encode(Encoding::Multipart, &fields)).await);
    let calls = h.recorder.calls.lock().unwrap();
    assert_eq!(
        calls[0].envelope,
        [
            "admin@wersdoerfer.de",
            "Admin@wersdoerfer.de",
            "c@example.org",
            "joerg@xn--wersdrfer-47a.de",
            "hidden@example.net"
        ]
    );
    assert_eq!(h.records("request")[0]["recipient_count"], 5);
}

#[tokio::test]
async fn amp_markup_utf8_byte_limit() {
    let prefix = "<html amp4email><body>";
    let suffix = "</body></html>";
    let padding = "a".repeat(200_000 - prefix.len() - suffix.len() - 1);
    let at_limit = format!("{prefix}{padding}a{suffix}");
    let over_limit = format!("{prefix}{padding}é{suffix}");
    let ordinary_body = "b".repeat(200_001);
    let fields = |amp| {
        without(
            &["text"],
            &[
                ("text", &ordinary_body),
                ("html", &ordinary_body),
                ("amp-html", amp),
            ],
        )
    };
    for encoding in ENCODINGS {
        let h = Harness::new();
        let accepted = h.homepage(encode(encoding, &fields(&at_limit))).await;
        assert_queued(&accepted);
        assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);

        let rejected = h.homepage(encode(encoding, &fields(&over_limit))).await;
        assert_error(&rejected, 413);
        assert_eq!(
            rejected.json["message"],
            "amp-html exceeds 200000 UTF-8 bytes"
        );
        assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn limits_are_413() {
    let file = |field, name| (field, name, "text/plain", b"x".as_slice());
    let big = vec![b'x'; 600_000];
    // MAX_ATTACHMENT_BYTES is 524,288: equal passes, one byte more is 413.
    let at_limit = vec![b'x'; 524_288];
    let over_limit = vec![b'x'; 524_289];
    let cases: Vec<(Vec<File<'_>>, u16)> = vec![
        (
            vec![("attachment", "a.bin", "application/octet-stream", &at_limit)],
            200,
        ),
        (
            vec![(
                "attachment",
                "a.bin",
                "application/octet-stream",
                &over_limit,
            )],
            413,
        ),
        (vec![("inline", "i.png", "image/png", &at_limit)], 200),
        (vec![("inline", "i.png", "image/png", &over_limit)], 413),
        (
            vec![("attachment", "hello.txt", "text/plain", b"hello".as_slice())],
            200,
        ),
        (
            vec![("attachment", "big.bin", "application/octet-stream", &big)],
            413,
        ),
        ((0..3).map(|_| file("attachment", "f.txt")).collect(), 200),
        ((0..4).map(|_| file("attachment", "f.txt")).collect(), 413),
        // A flood past Starlette's max_files is still 413.
        ((0..20).map(|_| file("attachment", "f.txt")).collect(), 413),
        ((0..4).map(|_| file("inline", "f.txt")).collect(), 413),
        (
            vec![
                file("attachment", "a"),
                file("attachment", "b"),
                file("inline", "c"),
                file("inline", "d"),
            ],
            413,
        ),
    ];
    for (files, status) in cases {
        let h = Harness::new();
        let reply = h.homepage(multipart(&MINIMUM, &files)).await;
        assert_eq!(reply.status(), status, "{}", files.len());
        if status == 413 {
            assert_error(&reply, 413);
            assert_eq!(h.records("request")[0]["result"], "too_large");
        }
    }
    // The aggregate counts UTF-8 bytes of the decoded texts: 600,000 bytes
    // that are no UTF-8 decode as latin-1 to 1,200,000 bytes, more than
    // MAX_BODY_BYTES in a body that is not.
    let mut body = multipart(&without(&["text"], &[]), &[]);
    body.body
        .truncate(body.body.len() - b"--relay-test-boundary--\r\n".len());
    body.body.extend_from_slice(
        b"--relay-test-boundary\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n",
    );
    body.body.extend(std::iter::repeat_n(0xe4, 600_000));
    body.body
        .extend_from_slice(b"\r\n--relay-test-boundary--\r\n");
    let h = Harness::new();
    assert_error(&h.homepage(body).await, 413);
    // Recipients: 10 pass, 11 are 413; counted before de-duplication.
    let ten: Vec<(&str, &str)> = (0..10).map(|_| ("to", "a@wersdoerfer.de")).collect();
    let eleven: Vec<(&str, &str)> = (0..11).map(|_| ("bcc", "a@wersdoerfer.de")).collect();
    for encoding in ENCODINGS {
        let h = Harness::new();
        assert_queued(&h.homepage(encode(encoding, &without(&["to"], &ten))).await);
        let reply = h
            .homepage(encode(encoding, &without(&["to"], &eleven)))
            .await;
        assert_error(&reply, 413);
    }
    // Starlette's field cap: max_recipients + 100 non-file fields.
    let names: Vec<String> = (0..107).map(|i| format!("h:X-A-{i}")).collect();
    let too_many: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
    let many = &too_many[..106];
    for encoding in ENCODINGS {
        let h = Harness::new();
        assert_queued(&h.homepage(encode(encoding, &with(many))).await);
        assert_error(&h.homepage(encode(encoding, &with(&too_many))).await, 413);
    }
}

#[tokio::test]
async fn inline_filenames() {
    for (filename, status) in [
        ("logo.png", 200),
        ("<logo.png>", 400),
        ("<logo.png", 400),
        ("logo.png>", 400),
        (" logo.png", 400),
        ("", 200),
    ] {
        let h = Harness::new();
        let files = [("inline", filename, "image/png", b"\x89PNG".as_slice())];
        let reply = h
            .homepage(multipart(
                &with(&[("html", "<img src=\"cid:logo.png\">")]),
                &files,
            ))
            .await;
        assert_eq!(reply.status(), status, "{filename:?}");
    }
    // Files where strings belong and strings where files belong.
    let h = Harness::new();
    let files = [("subject", "s.txt", "text/plain", b"x".as_slice())];
    assert_error(
        &h.homepage(multipart(&without(&["subject"], &[]), &files))
            .await,
        400,
    );
    let files = [("h:X-A", "s.txt", "text/plain", b"x".as_slice())];
    assert_error(&h.homepage(multipart(&MINIMUM, &files)).await, 400);
    assert_error(
        &h.homepage(encode(Encoding::Urlencoded, &with(&[("attachment", "x")])))
            .await,
        400,
    );
}

#[tokio::test]
async fn body_frame_limit_checked_before_copy() {
    fn body(second: &'static [u8]) -> Body {
        let chunks = [Ok::<_, std::io::Error>(b"abc".as_slice()), Ok(second)];
        Body::from_stream(futures_util::stream::iter(chunks))
    }

    let mut bytes = Vec::new();
    let deadline = TokioInstant::now() + BODY_READ_TIMEOUT;
    read_body(Body::empty(), 0, &mut bytes, deadline)
        .await
        .unwrap();
    assert!(bytes.is_empty());
    read_body(body(b"de"), 5, &mut bytes, deadline)
        .await
        .unwrap();
    assert_eq!(bytes, b"abcde");

    bytes.clear();
    let failure = read_body(body(b"def"), 5, &mut bytes, deadline)
        .await
        .unwrap_err();
    assert_eq!(failure.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(bytes, b"abc");
}

#[tokio::test]
async fn oversized_form_size_hint_refuses_without_polling() {
    use axum::body::Bytes;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let h = Harness::with(Settings {
        max_body_bytes: 5,
        ..settings()
    });
    for (content_type, expected) in [
        ("application/x-www-form-urlencoded", 413),
        ("multipart/form-data; boundary=test", 413),
        ("text/plain", 400),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let body_polls = Arc::clone(&polls);
        let body =
            http_body_util::Full::new(Bytes::from_static(b"abcdef")).inspect_frame(move |_| {
                body_polls.fetch_add(1, Ordering::Relaxed);
            });
        let request = Request::builder()
            .method("POST")
            .uri("/v3/mg.wersdoerfer.de/messages")
            .header("authorization", basic("api", HOMEPAGE_TOKEN))
            .header("content-type", content_type)
            .body(Body::new(body))
            .unwrap();
        let reply = h.send(request).await;
        assert_error(&reply, expected);
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{content_type}");
    }
    assert!(h.recorder.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn body_reading() {
    let h = Harness::new();
    // Malformed multipart: no boundary, broken framing.
    for content_type in ["multipart/form-data", "multipart/form-data; boundary=zzz"] {
        let mut body = encode(Encoding::Multipart, &MINIMUM);
        body.content_type = Some(content_type.to_owned());
        assert_error(&h.homepage(body).await, 400);
    }
    // Other content types give an empty form: 400 for the missing `from`.
    for content_type in [None, Some("text/plain"), Some("application/json")] {
        let mut body = encode(Encoding::Urlencoded, &MINIMUM);
        body.content_type = content_type.map(str::to_owned);
        assert_error(&h.homepage(body).await, 400);
    }
    // A chunked body over the limit: counted while read, 413 with a record.
    let h = Harness::with(Settings {
        max_body_bytes: 100,
        ..settings()
    });
    let chunks: Vec<Result<Vec<u8>, std::io::Error>> = vec![Ok(vec![b'a'; 60]), Ok(vec![b'b'; 60])];
    let request = Request::builder()
        .method("POST")
        .uri("/v3/mg.wersdoerfer.de/messages")
        .header("authorization", basic("api", HOMEPAGE_TOKEN))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap();
    let reply = h.send(request).await;
    assert_error(&reply, 413);
    assert_eq!(h.records("request")[0]["result"], "too_large");
    // Within the limit it is read; a declared length over it is the layer's
    // 413, before auth and without a record.
    let reply = h
        .post(
            None,
            "mg.wersdoerfer.de",
            Encoded {
                content_type: None,
                body: vec![b'x'; 101],
            },
        )
        .await;
    assert_eq!(reply.json, json!({"message": "Payload Too Large"}));
    assert_eq!(h.records("request").len(), 1);
}

#[tokio::test]
async fn decision_order() {
    let homepage = basic("api", HOMEPAGE_TOKEN);
    let big = vec![b'x'; 600_000];
    // (path domain, fields, files, status)
    let tag = ("o:tag", "x");
    let cases: Vec<(&str, Fields<'_>, Vec<File<'_>>, u16)> = vec![
        // Field rules (step 4) before the policy (step 5).
        ("evil.test", with(&[tag]), vec![], 400),
        ("evil.test", without(&["text"], &[]), vec![], 400),
        // First error in form order wins within step 4.
        (
            "mg.wersdoerfer.de",
            MINIMUM.to_vec(),
            vec![("attachment", "big.bin", "application/octet-stream", &big)],
            413,
        ),
        // Policy before subject, headers and recipients.
        (
            "evil.test",
            without(&["subject"], &[("subject", "a\nb")]),
            vec![],
            403,
        ),
        ("evil.test", with(&[("h:Bcc", "x@y.de")]), vec![], 403),
        ("evil.test", without(&["to"], &[]), vec![], 403),
        // Path domain (400 or 403) before the from address.
        (
            "evil.test",
            without(&["from"], &[("from", "not-an-email")]),
            vec![],
            403,
        ),
        (
            "a..b",
            without(&["from"], &[("from", "x@evil.test")]),
            vec![],
            400,
        ),
        // Subject (6) before custom headers (7) before recipients (8).
        (
            "mg.wersdoerfer.de",
            without(&["subject", "to"], &[("subject", "a\rb"), ("h:Bcc", "x")]),
            vec![],
            400,
        ),
        (
            "mg.wersdoerfer.de",
            {
                let mut f = with(&[("h:Bcc", "x")]);
                f.extend((0..11).map(|_| ("cc", "a@wersdoerfer.de")));
                f
            },
            vec![],
            400,
        ),
        // Recipient count (8) before the addresses (9).
        (
            "mg.wersdoerfer.de",
            (0..11)
                .map(|_| ("to", "bad@bad domain"))
                .chain(without(&["to"], &[]))
                .collect(),
            vec![],
            413,
        ),
        // D-1 at step 9: after the policy.
        (
            "evil.test",
            without(&["text"], &[("text", "")]),
            vec![],
            403,
        ),
    ];
    for (domain, fields, files, status) in &cases {
        let h = Harness::new();
        let reply = h
            .post(Some(&homepage), domain, multipart(fields, files))
            .await;
        assert_eq!(
            reply.status(),
            *status,
            "{domain} {fields:?} {}",
            reply.json
        );
        if files.is_empty() {
            let reply = h
                .post(
                    Some(&homepage),
                    domain,
                    encode(Encoding::Urlencoded, fields),
                )
                .await;
            assert_eq!(reply.status(), *status, "urlencoded {domain} {fields:?}");
        }
    }
    // An oversized attachment after o:tag is 400; before it, 413.
    let h = Harness::new();
    let files = [(
        "attachment",
        "big.bin",
        "application/octet-stream",
        big.as_slice(),
    )];
    let mut body = multipart(&with(&[tag]), &files);
    assert_error(&h.homepage(body).await, 400);
    body = multipart(&[], &files);
    let tail = multipart(&with(&[tag]), &[]).body;
    body.body
        .truncate(body.body.len() - b"--relay-test-boundary--\r\n".len());
    body.body.extend_from_slice(&tail);
    assert_error(&h.homepage(body).await, 413);
    // Bad auth wins over a malformed or oversized body.
    for content_type in ["multipart/form-data", "multipart/form-data; boundary=x"] {
        let body = Encoded {
            content_type: Some(content_type.to_owned()),
            body: b"garbage".to_vec(),
        };
        let reply = h
            .post(Some(&basic("api", "nope")), "mg.wersdoerfer.de", body)
            .await;
        assert_error(&reply, 401);
    }
}

#[tokio::test]
async fn submission_outcomes() {
    let refusal = |address: &str, code| Refusal {
        address: address.to_owned(),
        code,
    };
    for (outcome, status, result) in [
        (Err(SubmitError::Temporary), 503, "smtp_temporary"),
        (Err(SubmitError::Permanent), 502, "smtp_permanent"),
    ] {
        let h = Harness::new();
        *h.recorder.outcome.lock().unwrap() = outcome;
        let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
        assert_error(&reply, status);
        let record = &h.records("request")[0];
        assert_eq!(record["result"], result);
        assert!(record["message_id"].as_str().unwrap().starts_with('<'));
    }
    // Partial refusal: 200 and a WARNING with domains and codes only, or
    // 502 when FAIL_ON_PARTIAL_REFUSAL is set.
    let fields = with(&[
        ("to", "gone-user@Example.org"),
        ("bcc", "hidden-user@example.net"),
    ]);
    for strict in [false, true] {
        let h = Harness::with(Settings {
            fail_on_partial_refusal: strict,
            ..settings()
        });
        *h.recorder.outcome.lock().unwrap() = Ok(vec![
            refusal("gone-user@Example.org", Some(550)),
            refusal("hidden-user@example.net", Some(450)),
            refusal("x@example.org", Some(550)),
        ]);
        let reply = h.homepage(encode(Encoding::Urlencoded, &fields)).await;
        if strict {
            assert_error(&reply, 502);
        } else {
            assert_queued(&reply);
        }
        let warning = &h.records("recipients_refused")[0];
        assert_eq!(warning["level"], "WARNING");
        assert_eq!(warning["refused_count"], 3);
        assert_eq!(warning["recipient_count"], 3);
        assert_eq!(
            warning["refused"],
            json!([
                {"domain": "example.net", "code": 450},
                {"domain": "example.org", "code": 550}
            ])
        );
        let text = h.logs.lock().unwrap().join("");
        assert!(!text.contains("gone-user") && !text.contains("hidden-user"));
        let record = &h.records("request")[0];
        assert_eq!(record["result"], "partial_refusal");
        assert_eq!(record["refused_count"], 3);
        assert_eq!(record["status_code"], if strict { 502 } else { 200 });
    }
}

#[tokio::test]
async fn records_follow_the_information_boundary() {
    let h = Harness::new();
    assert_queued(&h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await);
    // Python test: a U-label path domain is logged as its A-label.
    let reply = h
        .post(
            Some(&basic("api", HOMEPAGE_TOKEN)),
            "wersd%C3%B6rfer.de",
            encode(Encoding::Urlencoded, &MINIMUM),
        )
        .await;
    assert_eq!(reply.status(), 403);
    let lines = h.logs.lock().unwrap().join("");
    let header = basic("api", HOMEPAGE_TOKEN);
    let encoded = header.trim_start_matches("Basic ");
    for secret in [HOMEPAGE_TOKEN, SMTP_PASSWORD, encoded, header.as_str()] {
        assert!(!lines.contains(secret), "{secret}");
    }
    let records = h.records("request");
    assert_eq!(records[1]["path_domain"], "xn--wersdrfer-47a.de");
    assert_eq!(records[1]["result"], "policy_error");
    assert_eq!(records[1]["error_class"], "PolicyError");
    // The logged `from` is capped at 320 characters.
    let long = format!("{}@wersdoerfer.de", "ä".repeat(400));
    let h = Harness::new();
    h.homepage(encode(
        Encoding::Urlencoded,
        &without(&["from"], &[("from", &long)]),
    ))
    .await;
    let from = h.records("request")[0]["from"].as_str().unwrap().to_owned();
    assert_eq!(from.chars().count(), 320);
    // An oversized unauthenticated path still yields exactly one request record
    // that fits the writer's per-record envelope: the path domain is capped too.
    let h = Harness::new();
    let reply = h
        .post(
            None,
            &"%01".repeat(20_000),
            encode(Encoding::Urlencoded, &MINIMUM),
        )
        .await;
    assert_eq!(reply.status(), 401);
    let records = h.records("request");
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0]["path_domain"].as_str().unwrap().chars().count(),
        320
    );
    let longest = h
        .logs
        .lock()
        .unwrap()
        .iter()
        .map(String::len)
        .max()
        .unwrap();
    assert!(longest <= crate::log::MAX_LOG_RECORD_BYTES);
    // No record below the configured level.
    let (logger, lines) = Logger::capturing(Level::Warning);
    let quiet = Relay::new(settings(), tokens(), logger, Box::new(Panicking));
    let state = Arc::new(AppState {
        relay: Arc::new(quiet),
    });
    let request = Request::builder()
        .method("POST")
        .uri("/v3/mg.wersdoerfer.de/messages")
        .body(Body::empty())
        .unwrap();
    let response = router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(lines.lock().unwrap().is_empty());
}

#[tokio::test]
async fn request_severity_follows_final_status() {
    for threshold in [Level::Info, Level::Warning] {
        for (status, result) in [
            (200, "ok"),
            (500, "internal_error"),
            (502, "smtp_permanent"),
            (503, "smtp_temporary"),
        ] {
            let (logger, logs) = Logger::capturing(threshold);
            let recorder = relay_recorder();
            *recorder.outcome.lock().unwrap() = match status {
                502 => Err(SubmitError::Permanent),
                503 => Err(SubmitError::Temporary),
                _ => Ok(Vec::new()),
            };
            let submitter: Box<dyn Submitter> = if status == 500 {
                Box::new(Panicking)
            } else {
                Box::new(Shared(Arc::clone(&recorder)))
            };
            let h = Harness {
                relay: Arc::new(Relay::new(settings(), tokens(), logger, submitter)),
                recorder,
                logs,
            };
            let fields = without(
                &["subject", "text"],
                &[
                    ("to", "synthetic-private-recipient@example.test"),
                    ("subject", "synthetic-private-message"),
                    ("text", "synthetic-private-message"),
                ],
            );
            let reply = h.homepage(encode(Encoding::Urlencoded, &fields)).await;
            assert_eq!(reply.status(), status);
            let records = h.records("request");
            if status == 200 && threshold == Level::Warning {
                assert!(records.is_empty());
            } else {
                assert_eq!(records.len(), 1);
                assert_eq!(
                    records[0]["level"],
                    if status == 200 { "INFO" } else { "ERROR" }
                );
                assert_eq!(records[0]["result"], result);
                assert_eq!(records[0]["status_code"], status);
                assert_eq!(records[0]["token_label"], "homepage-staging");
            }
            let shown = logs.lock().unwrap().join("");
            for secret in [
                "synthetic-private-recipient",
                "synthetic-private-message",
                HOMEPAGE_TOKEN,
                SMTP_PASSWORD,
                &basic("api", HOMEPAGE_TOKEN),
            ] {
                assert!(!shown.contains(secret));
            }
            for policy in tokens() {
                assert!(!shown.contains(&policy.token_sha256));
            }
        }
    }
}

#[tokio::test]
async fn route_matching() {
    let h = Harness::new();
    let request = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    };
    let reply = h
        .send(request("GET", "/v3/mg.wersdoerfer.de/messages"))
        .await;
    assert_eq!(reply.status(), 405);
    assert_eq!(reply.headers.get("allow").unwrap(), "POST");
    let reply = h
        .send(request("HEAD", "/v3/mg.wersdoerfer.de/messages"))
        .await;
    assert_eq!(reply.status(), 405);
    let reply = h
        .send(request("POST", "/v3/mg.wersdoerfer.de/messages/"))
        .await;
    assert_eq!(reply.status(), 307);
    for uri in [
        "/v3/a%2Fb/messages",
        "/v3//messages",
        "/v3/mg.wersdoerfer.de/messages.mime",
        "/v3/mg.wersdoerfer.de/events",
    ] {
        let reply = h.send(request("POST", uri)).await;
        assert_eq!(reply.json, json!({"detail": "Not Found"}), "{uri}");
    }
    // The decoded path and `$` before a final newline, as Starlette.
    let reply = h
        .send(request("POST", "/v3/mg.wersdoerfer.de/messages%0A"))
        .await;
    assert_eq!(reply.status(), 401);
    assert!(h.records("request").len() == 1);
}

/// The client shapes of production (`handoff/phase1-code-clients.md`):
/// Anymail 15.2 urlencoded, the recorder's multipart in every field order.
#[tokio::test]
async fn production_shapes() {
    let anymail = [
        ("from", "Homepage <jochen-homepage@wersdoerfer.de>"),
        ("to", "admin@wersdoerfer.de"),
        ("to", "Jörg Ö <joerg@example.org>"),
        (
            "subject",
            "[Django] ERROR (EXTERNAL IP): Internal Server Error: /über/",
        ),
        ("h:Auto-Submitted", "auto-generated"),
        (
            "text",
            "Traceback (most recent call last):\n  File \"x\", line 1\n",
        ),
        ("html", "<p>Grüße</p>"),
    ];
    let h = Harness::new();
    assert_queued(&h.homepage(encode(Encoding::Urlencoded, &anymail)).await);
    assert_queued(
        &h.homepage(encode(Encoding::Urlencoded, &anymail[..6]))
            .await,
    );
    let recorder = [
        ("from", "Recorder <recorder@wersdoerfer.de>"),
        ("to", "jochen@wersdoerfer.de"),
        ("subject", "Dein Anmeldelink"),
        (
            "text",
            "Hallo,\n\nhier ist dein Link: https://example.test/x?y=1&z=2\n",
        ),
    ];
    let auth = basic("api", RECORDER_TOKEN);
    let mut orders = 0;
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                if a == b || a == c || b == c {
                    continue;
                }
                let d = 6 - a - b - c;
                let fields = [recorder[a], recorder[b], recorder[c], recorder[d]];
                let reply = h
                    .post(Some(&auth), "mg.wersdoerfer.de", multipart(&fields, &[]))
                    .await;
                assert_queued(&reply);
                orders += 1;
            }
        }
    }
    assert_eq!(orders, 24);
}

struct Panicking;

impl Submitter for Panicking {
    fn submit(&self, _message: BuiltMessage) -> Submission<'_> {
        Box::pin(async { panic!("submitter failure") })
    }
}

/// A panic in the request task is a 500 and still writes the one record.
#[tokio::test]
async fn panics_are_500_with_a_record() {
    let (logger, lines) = Logger::capturing(Level::Info);
    let relay = Relay::new(settings(), tokens(), logger, Box::new(Panicking));
    let h = Harness {
        relay: Arc::new(relay),
        recorder: relay_recorder(),
        logs: lines,
    };
    let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
    assert_error(&reply, 500);
    let records = h.records("request");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["result"], "internal_error");
    assert_eq!(records[0]["status_code"], 500);
    assert_eq!(records[0]["token_label"], "homepage-staging");
}

fn relay_recorder() -> Arc<Recorder> {
    Arc::new(Recorder {
        calls: Mutex::new(Vec::new()),
        outcome: Mutex::new(Ok(Vec::new())),
    })
}

/// Blocks submissions to [`SLOW`] until released (`GatedSubmitter` of
/// `tests/test_nonblocking_submit.py`).
struct Gated {
    entered: tokio::sync::Notify,
    release: tokio::sync::watch::Sender<bool>,
    recipients: Mutex<Vec<Vec<String>>>,
}

const SLOW: &str = "slow@wersdoerfer.de";

struct GatedShared(Arc<Gated>);

impl Submitter for GatedShared {
    fn submit(&self, message: BuiltMessage) -> Submission<'_> {
        let gate = Arc::clone(&self.0);
        Box::pin(async move {
            gate.recipients
                .lock()
                .unwrap()
                .push(message.envelope.clone());
            if message.envelope.iter().any(|r| r == SLOW) {
                gate.entered.notify_one();
                let mut release = gate.release.subscribe();
                tokio::time::timeout(Duration::from_secs(5), release.wait_for(|r| *r))
                    .await
                    .expect("the gated submitter was released")
                    .unwrap();
            }
            Ok(Vec::new())
        })
    }
}

fn gated(settings: Settings) -> (Harness, Arc<Gated>) {
    let gate = Arc::new(Gated {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::watch::channel(false).0,
        recipients: Mutex::new(Vec::new()),
    });
    let shared = Arc::clone(&gate);
    let h = Harness::with_submitter(settings, |_| Box::new(GatedShared(shared)));
    (h, gate)
}

fn post_to(h: &Harness, to: &'static str) -> tokio::task::JoinHandle<Reply> {
    let h = h.clone();
    tokio::spawn(async move {
        h.homepage(encode(
            Encoding::Urlencoded,
            &without(&["to"], &[("to", to)]),
        ))
        .await
    })
}

async fn entered(gate: &Gated) {
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .expect("the slow send reached the submitter");
}

/// `test_nonblocking_submit.py`: a hanging submission blocks neither
/// `/health` nor other sends.
#[tokio::test]
async fn health_and_other_sends_stay_responsive_while_a_send_hangs() {
    let (h, gate) = gated(settings());
    let slow = post_to(&h, SLOW);
    entered(&gate).await;
    let health = tokio::time::timeout(Duration::from_secs(5), h.health())
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(health.json, json!({"status": "ok"}));
    let other = tokio::time::timeout(Duration::from_secs(5), post_to(&h, "admin@wersdoerfer.de"))
        .await
        .unwrap()
        .unwrap();
    assert_queued(&other);
    assert!(
        !slow.is_finished(),
        "the slow send finished before it was released"
    );
    gate.release.send_replace(true);
    assert_queued(&slow.await.unwrap());
    assert_eq!(
        *gate.recipients.lock().unwrap(),
        [
            vec![SLOW.to_owned()],
            vec!["admin@wersdoerfer.de".to_owned()]
        ]
    );
}

/// Overload is rejected before reading a body or constructing MIME.
#[tokio::test]
async fn admission_rejects_before_body_but_not_health() {
    let (h, gate) = gated(Settings {
        smtp_max_concurrency: 1,
        ..settings()
    });
    let slow = post_to(&h, SLOW);
    entered(&gate).await;
    for _ in 0..3 {
        let body = Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<Vec<u8>, std::io::Error>>> {
                panic!("overloaded request body was read")
            },
        ));
        let request = Request::builder()
            .method("POST")
            .uri("/v3/mg.wersdoerfer.de/messages")
            .header("authorization", basic("api", HOMEPAGE_TOKEN))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), h.send(request))
            .await
            .unwrap();
        assert_eq!(reply.status(), 503);
        assert_eq!(reply.json, json!({"message": "Relay busy; retry later"}));
    }
    assert_eq!(h.health().await.status(), 200);
    assert_eq!(*gate.recipients.lock().unwrap(), [vec![SLOW.to_owned()]]);
    gate.release.send_replace(true);
    assert_queued(&slow.await.unwrap());
    assert_queued(&post_to(&h, "admin@wersdoerfer.de").await.unwrap());
    assert_eq!(gate.recipients.lock().unwrap().len(), 2);
    let overloaded: Vec<_> = h
        .records("request")
        .into_iter()
        .filter(|record| record["result"] == "overloaded")
        .collect();
    assert_eq!(overloaded.len(), 3);
    for record in overloaded {
        assert_eq!(record["status_code"], 503);
        assert_eq!(record["error_class"], "AdmissionLimitError");
    }
}

/// The route with the SMTP submitter against the fake server.
async fn smtp_harness(scenario: Json, settings: Settings) -> (Harness, FakeSmtp) {
    let server = FakeSmtp::start(&scenario, Some(PKI.by_name("good"))).await;
    let port = server.port;
    let session_timeout = settings.smtp_session_timeout_s;
    let h = Harness::with_submitter(settings, |logger| {
        let mut smtp = smtp_submitter(port, true, 5.0, logger);
        smtp.set_session_timeout_for_test(session_timeout);
        Box::new(smtp)
    });
    (h, server)
}

/// `test_smtp_outcomes.py` through the endpoint: refusals of the sender
/// and the recipient with each code, a QUIT failure after an accepted
/// message (also with a partial refusal and `FAIL_ON_PARTIAL_REFUSAL`), a
/// DATA failure not hidden by a QUIT failure; never a reply text.
#[tokio::test]
async fn smtp_outcomes_through_the_endpoint() {
    for code in [421, 450, 451, 550] {
        for scenario in [json!({"rcpt": {"admin": code}}), json!({"mail": code})] {
            let (h, _server) = smtp_harness(scenario.clone(), settings()).await;
            let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
            assert_error(&reply, if code < 500 { 503 } else { 502 });
            assert!(!reply.json.to_string().contains("result"), "{scenario}");
            let record = &h.records("request")[0];
            let expected = if code < 500 {
                "smtp_temporary"
            } else {
                "smtp_permanent"
            };
            assert_eq!(record["result"], expected, "{scenario}");
        }
    }
    let partial = with(&[("cc", "nope@wersdoerfer.de")]);
    for refused in [false, true] {
        for strict in [false, true] {
            let scenario = if refused {
                json!({"quit": 500, "rcpt": {"nope": 550}})
            } else {
                json!({"quit": 500})
            };
            let settings = Settings {
                fail_on_partial_refusal: strict,
                ..settings()
            };
            let (h, server) = smtp_harness(scenario, settings).await;
            let reply = h.homepage(encode(Encoding::Urlencoded, &partial)).await;
            if strict && refused {
                assert_error(&reply, 502);
                let message = reply.json["message"].as_str().unwrap();
                assert!(message.contains("sent to the others"), "{message}");
            } else {
                assert_queued(&reply);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(server.sessions()[0].message.is_some());
            assert_eq!(h.records("smtp_cleanup_failed").len(), 1);
            let record = &h.records("request")[0];
            let result = if refused { "partial_refusal" } else { "ok" };
            assert_eq!(record["result"], result);
            assert_eq!(h.records("recipients_refused").len(), usize::from(refused));
        }
    }
    let (h, _server) = smtp_harness(json!({"data": 451, "quit": 500}), settings()).await;
    let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
    assert_error(&reply, 503);
    assert_eq!(h.records("smtp_cleanup_failed").len(), 1);
}

#[tokio::test]
async fn smtp_data_verdict_survives_quit_and_log_writer_failure() {
    for (code, status, message) in [
        (250, 200, "Queued. Thank you."),
        (451, 503, "Upstream SMTP temporarily unavailable"),
        (552, 502, "Upstream SMTP rejected the message"),
    ] {
        let logger = Logger::new(Level::Info).unwrap();
        let retiring_logger = logger.clone();
        let server = FakeSmtp::start_with_quit_hook(
            &json!({"data_end": code, "quit": 500}),
            Some(PKI.by_name("good")),
            move || {
                // The client has consumed the final DATA reply and is waiting for QUIT.
                assert_eq!(
                    retiring_logger.shutdown(Duration::from_secs(2)),
                    crate::log::DrainOutcome::Completed
                );
            },
        )
        .await;
        let smtp = smtp_submitter(server.port, true, 5.0, logger.clone());
        let relay = Arc::new(Relay::new(
            Settings {
                public_host: "relay.example.test".to_owned(),
                ..Settings::from_env([]).unwrap()
            },
            vec![token(
                "test",
                "test-token",
                "example.test",
                "example.test",
                &[],
            )],
            logger.clone(),
            Box::new(smtp),
        ));
        let body = encode(
            Encoding::Urlencoded,
            &[
                ("from", "sender@example.test"),
                ("to", "receiver@example.test"),
                ("subject", "test"),
                ("text", "test"),
            ],
        );
        let request = Request::post("/v3/example.test/messages")
            .header("content-type", body.content_type.unwrap())
            .header("authorization", basic("api", "test-token"))
            .body(Body::from(body.body))
            .unwrap();

        let reply = Harness::send_to(relay, request).await;
        assert_eq!(reply.status(), status, "DATA {code}: {}", reply.json);
        assert_eq!(reply.json["message"], message);
        assert_eq!(
            logger.losses().queue_unavailable,
            2,
            "cleanup and request logs"
        );

        let sessions = server.sessions();
        let [session] = sessions.as_slice() else {
            panic!("expected exactly one SMTP session for DATA {code}");
        };
        let commands = session.commands();
        assert_eq!(commands.iter().filter(|verb| *verb == "DATA").count(), 1);
        assert_eq!(commands.last().map(String::as_str), Some("QUIT"));
        assert_eq!(session.log.last().map(String::as_str), Some("S: 500 bye"));
        let wire = std::str::from_utf8(session.message.as_ref().unwrap()).unwrap();
        if code == 250 {
            let id = reply.json["id"].as_str().unwrap();
            assert!(wire.contains(&format!("\r\nMessage-ID: {id}\r\n")));
        } else {
            assert_error(&reply, status);
        }
    }
}

#[tokio::test]
async fn smtp_data_outcomes_distinguish_an_unknown_result() {
    const UNCERTAIN: &str =
        "Upstream SMTP delivery outcome unknown; verify delivery before retrying";
    for (scenario, status, result, message, transferred) in [
        (
            json!({"fault": {"data": "close"}}),
            503,
            "smtp_temporary",
            "Upstream SMTP temporarily unavailable",
            false,
        ),
        (
            json!({"fault": {"data_end": "close"}}),
            503,
            "smtp_outcome_unknown",
            UNCERTAIN,
            true,
        ),
        (
            json!({"fault": {"data_end": "hang"}}),
            503,
            "smtp_outcome_unknown",
            UNCERTAIN,
            true,
        ),
        (
            json!({"data_end": 450}),
            503,
            "smtp_temporary",
            "Upstream SMTP temporarily unavailable",
            true,
        ),
        (
            json!({"data_end": 552}),
            502,
            "smtp_permanent",
            "Upstream SMTP rejected the message",
            true,
        ),
    ] {
        let (h, server) = smtp_harness(
            scenario.clone(),
            Settings {
                smtp_session_timeout_s: 1.0,
                ..settings()
            },
        )
        .await;
        let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
        assert_error(&reply, status);
        assert_eq!(reply.json["message"], message, "{scenario}");
        let records = h.records("request");
        assert_eq!(records.len(), 1, "{scenario}");
        assert_eq!(records[0]["result"], result, "{scenario}");
        let sessions = server.sessions();
        assert_eq!(sessions.len(), 1, "{scenario}");
        let session = &sessions[0];
        assert_eq!(
            session
                .commands()
                .iter()
                .filter(|command| *command == "DATA")
                .count(),
            1,
            "{scenario}",
        );
        assert_eq!(session.message.is_some(), transferred, "{scenario}");
    }
}

/// PLAN.md 2.9: `/health` answers while an SMTP session hangs.
#[tokio::test]
async fn health_answers_while_an_smtp_session_hangs() {
    let (h, server) = smtp_harness(json!({"fault": {"data_end": "hang"}}), settings()).await;
    let pending = post_to(&h, "admin@wersdoerfer.de");
    let started = Instant::now();
    while server
        .sessions()
        .first()
        .is_none_or(|s| s.message.is_none())
    {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no message arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let health = tokio::time::timeout(Duration::from_secs(1), h.health())
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert!(!pending.is_finished());
}

/// Bypass attempts of the threat model (`docs/security.md`).
#[path = "security_tests.rs"]
mod security;

/// Both a stalled upload and a trickling upload use one total deadline.
#[tokio::test(start_paused = true)]
async fn body_total_deadline_releases_admission() {
    for trickle in [false, true] {
        let h = Harness::with(Settings {
            smtp_max_concurrency: 1,
            ..settings()
        });
        let chunks = futures_util::stream::unfold((), move |()| async move {
            if trickle {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Some((Ok::<_, std::io::Error>(vec![b'x']), ()))
            } else {
                std::future::pending().await
            }
        });
        let request = Request::builder()
            .method("POST")
            .uri("/v3/mg.wersdoerfer.de/messages")
            .header(header::AUTHORIZATION, basic("api", HOMEPAGE_TOKEN))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from_stream(chunks))
            .unwrap();
        let start = tokio::time::Instant::now();
        let reply = tokio::time::timeout(Duration::from_secs(31), h.send(request))
            .await
            .expect("body must expire within 30 seconds");
        assert_eq!(reply.status, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(tokio::time::Instant::now() - start, Duration::from_secs(30));
        assert!(h.recorder.calls.lock().unwrap().is_empty());
        assert_eq!(
            h.homepage(encode(Encoding::Urlencoded, &MINIMUM))
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn ready_empty_body_frames_honor_deadline_and_release_admission() {
    let h = Harness::with(Settings {
        smtp_max_concurrency: 1,
        ..settings()
    });
    let Encoded { content_type, body } = encode(Encoding::Multipart, &MINIMUM);
    let mut valid_multipart = Some(body);
    let mut empty_frames = 0;
    let chunks = futures_util::stream::poll_fn(move |_| {
        if empty_frames == 0 {
            // Inject expiry while the admitted upload is continuously ready.
            tokio::spawn(tokio::time::advance(BODY_READ_TIMEOUT));
        }
        // Without a cooperative yield, the upload reaches the valid form
        // before the clock task can run. Keep that regression bounded.
        let chunk = if empty_frames < 2048 {
            empty_frames += 1;
            Some(Vec::new())
        } else {
            valid_multipart.take()
        };
        std::task::Poll::Ready(chunk.map(Ok::<_, std::io::Error>))
    });
    let request = Request::builder()
        .method("POST")
        .uri("/v3/mg.wersdoerfer.de/messages")
        .header(header::AUTHORIZATION, basic("api", HOMEPAGE_TOKEN))
        .header(header::CONTENT_TYPE, content_type.unwrap())
        .body(Body::from_stream(chunks))
        .unwrap();
    let reply = h.send(request).await;
    assert_error(&reply, 408);
    assert_eq!(h.records("request")[0]["result"], "body_timeout");
    assert!(h.recorder.calls.lock().unwrap().is_empty());

    let reply = h.homepage(encode(Encoding::Multipart, &MINIMUM)).await;
    assert_queued(&reply);
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn bounded_smtp_sessions_release_admission() {
    for (phase, fault, budget) in [
        ("banner", "drip", 0.2),
        ("banner", "oversized", 10.0),
        ("ehlo_tls", "oversized", 10.0),
    ] {
        let (h, server) = smtp_harness(
            json!({"fault": {phase: fault}, "first_session_only": true}),
            Settings {
                smtp_max_concurrency: 1,
                smtp_session_timeout_s: budget,
                ..settings()
            },
        )
        .await;
        let reply = tokio::time::timeout(
            Duration::from_secs(3),
            h.homepage(encode(Encoding::Urlencoded, &MINIMUM)),
        )
        .await
        .expect("SMTP resource limits must finish the request");
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        let sessions = server.sessions();
        assert!(
            sessions[0]
                .log
                .iter()
                .any(|line| line == &format!("S: <{fault} at {phase}>"))
        );
        if phase == "ehlo_tls" {
            assert!(sessions[0].tls);
        }
        assert!(sessions[0].message.is_none());
        assert!(
            !sessions[0]
                .log
                .iter()
                .any(|line| line == "S: <oversized completed>")
        );
        assert_eq!(
            h.homepage(encode(Encoding::Urlencoded, &MINIMUM))
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(server.sessions().len(), 2);
        let logs = serde_json::to_string(&h.records("request")).unwrap();
        assert!(!logs.contains("synthetic-private-reply"));
    }
}

/// Runs on one Tokio worker. A watchdog releases the synthetic parser even
/// on regression, so an inline parse fails an assertion rather than hanging.
#[tokio::test]
async fn parsing_keeps_runtime_capacity_and_shutdown_owned() {
    let mut h = Harness::with(Settings {
        smtp_max_concurrency: 1,
        ..settings()
    });
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Mutex::new(Some(entered_tx));
    let parser_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished = parser_finished.clone();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    Arc::get_mut(&mut h.relay).unwrap().parse_hook = Some(Arc::new(move || {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
            tx.send(()).unwrap();
            release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
            finished.store(true, std::sync::atomic::Ordering::Release);
        }
    }));
    let watchdog_tx = release_tx.clone();
    let (cancel_tx, cancel_rx) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if cancel_rx.recv_timeout(Duration::from_millis(700)).is_err() {
            let _ = watchdog_tx.send(());
        }
    });
    let caller = post_to(&h, "admin@wersdoerfer.de");
    entered_rx.await.unwrap();
    assert_eq!(h.health().await.status(), 200);
    assert!(
        !parser_finished.load(std::sync::atomic::Ordering::Acquire),
        "health ran only after parser release"
    );
    caller.abort(); // The service's tracked request still owns its work.
    assert_eq!(
        post_to(&h, "admin@wersdoerfer.de").await.unwrap().status(),
        503
    );
    h.relay.tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), h.relay.tasks.wait())
            .await
            .is_err()
    );
    release_tx.send(()).unwrap();
    cancel_tx.send(()).unwrap();
    watchdog.join().unwrap();
    tokio::time::timeout(Duration::from_secs(2), h.relay.tasks.wait())
        .await
        .unwrap();
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
    assert_queued(&post_to(&h, "admin@wersdoerfer.de").await.unwrap());
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn aborted_blocking_waiter_cannot_release_parser_capacity() {
    let slots = Arc::new(Semaphore::new(1));
    let slot = slots.clone().try_acquire_owned().unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let work = tokio::spawn(offload(slot, move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }));
    entered_rx.await.unwrap();
    work.abort();
    let _ = work.await;
    assert!(slots.try_acquire().is_err());
    release_tx.send(()).unwrap();
    let _slot = tokio::time::timeout(Duration::from_secs(2), slots.acquire())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn duplicate_inline_ids_never_submit() {
    let h = Harness::new();
    let files = [
        ("inline", "logo.png", "image/png", b"first".as_slice()),
        ("inline", "logo.png", "image/png", b"second".as_slice()),
    ];
    assert_error(&h.homepage(multipart(&MINIMUM, &files)).await, 400);
    assert!(h.recorder.calls.lock().unwrap().is_empty());
}

#[test]
fn upload_metadata_count_stops_after_limit() {
    let mut checked = 0;
    let chars = "é🦀界suffix".chars().inspect(|_| checked += 1);

    assert!(exceeds_char_limit(chars, 2));
    assert_eq!(checked, 3);
    assert!(!exceeds_char_limit("é🦀".chars(), 2));
}

#[tokio::test]
async fn upload_metadata_header_limit() {
    for field in ["attachment", "inline"] {
        for metadata in ["filename", "content_type"] {
            for length in [40, 41] {
                let mut config = settings();
                config.max_header_value_length = 40;
                let h = Harness::with(config);
                let filename = if metadata == "filename" {
                    "ä".repeat(length)
                } else {
                    "ok.png".to_owned()
                };
                let ct = if metadata == "content_type" {
                    format!("image/png; x={}", "a".repeat(length - 13))
                } else {
                    "image/png".to_owned()
                };
                let reply = h
                    .homepage(multipart(
                        &MINIMUM,
                        &[(field, &filename, &ct, b"synthetic")],
                    ))
                    .await;
                assert_eq!(
                    reply.status(),
                    if length == 40 { 200 } else { 400 },
                    "{field} {metadata} {length}: {}",
                    reply.json
                );
                assert_eq!(
                    h.recorder.calls.lock().unwrap().len(),
                    usize::from(length == 40)
                );
            }
        }
    }
}

#[tokio::test]
async fn duplicate_singletons_rejected() {
    for encoding in [Encoding::Urlencoded, Encoding::Multipart] {
        for (first, second) in [
            ("subject", "subject"),
            ("text", "text"),
            ("html", "html"),
            ("amp-html", "amp-html"),
            ("h:X-Tag", "h:X-Tag"),
            ("h:Reply-To", "h:reply-to"),
            ("h:X-Tag", "h:x-tag"),
        ] {
            let h = Harness::new();
            let fields = without(
                &[first],
                &[(first, "bob@example.org"), (second, "bob@example.org")],
            );
            assert_error(&h.homepage(encode(encoding, &fields)).await, 400);
            assert!(h.recorder.calls.lock().unwrap().is_empty());
        }
    }
}

/// Singleton ambiguity wins over authentication, admission and body acquisition.
#[tokio::test]
async fn duplicate_http_singletons_before_body_and_admission() {
    for name in ["authorization", "content-type"] {
        for identical in [true, false] {
            for reverse in [true, false] {
                let h = Harness::new();
                let _slots = h
                    .relay
                    .smtp_slots
                    .acquire_many(h.relay.settings.smtp_max_concurrency)
                    .await
                    .unwrap();
                let first = if name == "authorization" {
                    basic("api", HOMEPAGE_TOKEN)
                } else {
                    "application/x-www-form-urlencoded".to_owned()
                };
                let second = if identical {
                    first.clone()
                } else if name == "authorization" {
                    "Basic invalid".to_owned()
                } else {
                    "text/plain".to_owned()
                };
                let (first, second) = if reverse {
                    (second, first)
                } else {
                    (first, second)
                };
                let body = Body::from_stream(futures_util::stream::poll_fn(
                    |_| -> std::task::Poll<Option<Result<Vec<u8>, std::io::Error>>> {
                        panic!("ambiguous request body was read")
                    },
                ));
                let mut request = Request::builder()
                    .method("POST")
                    .uri("/v3/mg.wersdoerfer.de/messages")
                    .header(name, first)
                    .header(name, second);
                if name == "content-type" {
                    request = request.header("authorization", basic("api", HOMEPAGE_TOKEN));
                }
                let reply = h.send(request.body(body).unwrap()).await;
                assert_eq!(reply.status(), 400);
                assert_eq!(
                    reply.json,
                    json!({"message": "duplicate singleton HTTP header"})
                );
                assert!(h.recorder.calls.lock().unwrap().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn empty_multipart_boundary_rejected_before_body() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let recorder = relay_recorder();
    let (logger, logs) = Logger::capturing(Level::Info);
    let domain = "example.test";
    let password = "synthetic-form-token";
    let auth = basic("api", password);
    let h = Harness {
        relay: Arc::new(Relay::new(
            settings(),
            vec![token("form-test", password, domain, domain, &[])],
            logger,
            Box::new(Shared(Arc::clone(&recorder))),
        )),
        recorder,
        logs,
    };

    for boundary in ["", "\"\""] {
        let polls = Arc::new(AtomicUsize::new(0));
        let stream_polls = Arc::clone(&polls);
        let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            stream_polls.fetch_add(1, Ordering::Relaxed);
            std::task::Poll::Ready(None::<Result<Vec<u8>, std::io::Error>>)
        }));
        let request = Request::builder()
            .method("POST")
            .uri(format!("/v3/{domain}/messages"))
            .header("authorization", &auth)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .unwrap();
        let reply = h.send(request).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0, "boundary={boundary}");
        assert_eq!(reply.status(), 400);
        assert_eq!(reply.json, json!({"message": "malformed form"}));
        assert!(h.recorder.calls.lock().unwrap().is_empty());
    }

    let body = multipart(
        &[
            ("from", "sender@example.test"),
            ("to", "recipient@example.test"),
            ("subject", "Test"),
            ("text", "Test"),
        ],
        &[],
    );
    assert_queued(&h.post(Some(&auth), domain, body).await);
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn custom_header_names_are_admitted_before_storage() {
    let oversized = format!("h:X-{}", "a".repeat(4_000));
    let fields = with(&[(&oversized, "harmless")]);
    let items = fields
        .iter()
        .map(|&(key, value)| (key.to_owned(), Value::Text(value.to_owned())))
        .collect();
    let parsed = parse_form(items, &settings()).unwrap();
    assert!(
        parsed.headers.is_empty(),
        "oversized header reached parsed storage"
    );

    for encoding in ENCODINGS {
        let h = Harness::new();
        let reply = h.homepage(encode(encoding, &fields)).await;
        assert_eq!(reply.status(), 400);
        assert_eq!(reply.json, json!({"message": "invalid header"}));
        assert_eq!(h.records("request")[0]["error_class"], "HeaderTooLongError");

        for extra in [
            vec![("h:X-Tag", "one"), ("h:x-tag", "two")],
            vec![
                (&oversized, "harmless"),
                ("h:X-Tag", "one"),
                ("h:x-tag", "two"),
            ],
        ] {
            let reply = h.homepage(encode(encoding, &with(&extra))).await;
            assert_eq!(reply.status(), 400);
            assert_eq!(reply.json, json!({"message": "duplicate custom header"}));
        }

        let preceding_value = with(&[("h:X-Tag", "a\rb"), (&oversized, "harmless")]);
        let reply = h.homepage(encode(encoding, &preceding_value)).await;
        assert_eq!(reply.status(), 400);
        assert_eq!(
            h.records("request")[3]["error_class"],
            "HeaderInjectionError"
        );

        // Python's duplicate check covers every name, before name policy.
        let upper = oversized.to_uppercase().replacen("H:", "h:", 1);
        let repeated_name = with(&[(&oversized, "one"), (&upper, "two")]);
        let reply = h.homepage(encode(encoding, &repeated_name)).await;
        assert_eq!(reply.status(), 400);
        assert_eq!(reply.json, json!({"message": "duplicate custom header"}));
        assert_eq!(h.records("request")[4]["error_class"], "BadRequestError");
        assert!(h.recorder.calls.lock().unwrap().is_empty());
    }

    let h = Harness::new();
    let upload = (&*oversized, "file.txt", "text/plain", &b"test"[..]);
    let reply = h.homepage(multipart(&MINIMUM, &[upload])).await;
    assert_eq!(reply.status(), 400);
    assert_eq!(reply.json, json!({"message": "header must be a string"}));
    assert!(h.recorder.calls.lock().unwrap().is_empty());
}

#[test]
fn repeated_header_names_match_python_lowercase() {
    let long = format!("X-{}", "a".repeat(80));
    for (first, second, repeated) in [
        ("X-Tag", "x-TAG", true),
        ("X-Tag", "X-Tags", false),
        ("X-\u{e9}", "x-\u{c9}", true),
        ("X-\u{e9}", "X-e", false),
        // KELVIN SIGN lowercases to ASCII `k`, as in Python.
        ("\u{212a}ey", "key", true),
        ("key", "\u{212a}EY", true),
        (long.as_str(), &long.to_uppercase(), true),
        (long.as_str(), &format!("{long}b"), false),
    ] {
        let (mut exact, mut hashed) = (HashSet::new(), HashSet::new());
        assert!(!repeats_header_name(first, &mut exact, &mut hashed));
        assert_eq!(
            repeats_header_name(second, &mut exact, &mut hashed),
            repeated,
            "{first:?} then {second:?}"
        );
        assert!(exact.iter().all(|name| name.len() <= 76 && name.is_ascii()));
    }
}

#[tokio::test]
async fn unrecognized_form_names_have_fixed_refusals() {
    let sentinel = "synthetic-private-field";
    for prefix in ["", "v:", "o:", "t:"] {
        for suffix in [
            "x".repeat(900_000),
            "x".repeat(4000),
            "\0\x1b[31m\u{2028}forged-event".to_owned(),
        ] {
            let key = format!("{prefix}{sentinel}{suffix}");
            for encoding in ENCODINGS {
                let h = Harness::new();
                let reply = h
                    .homepage(encode(encoding, &with(&[(&key, "value")])))
                    .await;
                assert_eq!(reply.status(), 400);
                let category = if matches!(encoding, Encoding::Multipart) && suffix.len() == 900_000
                {
                    "malformed form"
                } else if prefix.is_empty() {
                    "unknown field"
                } else {
                    "unsupported field"
                };
                assert_eq!(reply.json, json!({"message": category}));
                assert!(reply.json.to_string().len() < 64);
                assert!(h.recorder.calls.lock().unwrap().is_empty());
                assert!(!h.logs.lock().unwrap().join("").contains(sentinel));
            }
        }
    }
}

async fn recorder_send(h: &Harness) -> Reply {
    h.post(
        Some(&basic("api", RECORDER_TOKEN)),
        "mg.wersdoerfer.de",
        encode(Encoding::Urlencoded, &MINIMUM),
    )
    .await
}

/// T11 (Rust only): a token bucket per token label and a global cap, both
/// off by default; a refusal is Mailgun's 429 before admission or SMTP.
#[tokio::test]
async fn rate_limits_are_per_token_with_a_global_cap() {
    let h = Harness::new();
    for _ in 0..5 {
        let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
        assert_eq!(reply.status(), 200, "{}", reply.json);
    }

    let h = Harness::with(Settings {
        rate_limit_token_per_minute: 2,
        ..settings()
    });
    for _ in 0..2 {
        let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
        assert_eq!(reply.status(), 200, "{}", reply.json);
    }
    let reply = h.homepage(encode(Encoding::Multipart, &MINIMUM)).await;
    assert_error(&reply, 429);
    assert_eq!(reply.json["message"], "Too many requests");
    assert_eq!(reply.headers.get("retry-after").unwrap(), "30");
    assert_eq!(recorder_send(&h).await.status(), 200);
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 3);
    let records = h.records("request");
    assert_eq!(records[2]["token_label"], "homepage-staging");
    assert_eq!(records[2]["result"], "rate_limited");
    assert_eq!(records[2]["status_code"], 429);
    assert_eq!(records[2]["error_class"], "RateLimitError");
    assert_eq!(records[3]["result"], "ok");

    let h = Harness::with(Settings {
        rate_limit_global_per_minute: 1,
        ..settings()
    });
    let reply = h.homepage(encode(Encoding::Urlencoded, &MINIMUM)).await;
    assert_eq!(reply.status(), 200, "{}", reply.json);
    let reply = recorder_send(&h).await;
    assert_error(&reply, 429);
    assert_eq!(reply.headers.get("retry-after").unwrap(), "60");
    assert_eq!(h.recorder.calls.lock().unwrap().len(), 1);
}
