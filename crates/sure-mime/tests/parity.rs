//! Golden parity fixtures shared with `sure-mail`
//! (`packages/core/test/fixtures/mime/*.eml`, MIT).
//!
//! This pins the `sure-mime` side of the supported-subset contract: the five
//! fixtures parse, produce the expected structure/attachment metadata and
//! decode the expected body bytes. It is **not** a differential oracle; the
//! JS/AS side is not executed here. See `docs/INVARIANTS.md` §5
//! (`SURE-MIME-016`) and the divergence list.

use sure_mime::{parse_message, Limits, ParsedMessage};

fn parse(name: &str) -> ParsedMessage {
    let bytes: &[u8] = match name {
        "ascii-simple" => include_bytes!("fixtures/parity/ascii-simple.eml"),
        "nested-multipart" => include_bytes!("fixtures/parity/nested-multipart.eml"),
        "reply-chain" => include_bytes!("fixtures/parity/reply-chain.eml"),
        "unicode-attachment" => include_bytes!("fixtures/parity/unicode-attachment.eml"),
        "utf8-quoted" => include_bytes!("fixtures/parity/utf8-quoted.eml"),
        other => panic!("unknown fixture {other}"),
    };
    parse_message(bytes, &Limits::default()).expect("shared fixture must parse")
}

#[test]
fn ascii_simple_matches_shared_fixture() {
    let parsed = parse("ascii-simple");
    assert_eq!(parsed.parts.len(), 1);
    assert!(parsed.attachments.is_empty());
    assert_eq!(
        parsed.headers.first_value("subject"),
        Some(b"Invoice October".as_slice())
    );
    assert_eq!(
        parsed.body,
        b"Hi,\r\nPlease find the invoice attached.\r\n\r\nRegards,\r\nMe\r\n"
    );
}

#[test]
fn nested_multipart_matches_shared_fixture() {
    let parsed = parse("nested-multipart");
    assert_eq!(parsed.parts.len(), 5);
    assert_eq!(parsed.summary.max_depth, 2);
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(
        parsed.attachments[0].meta.filename.as_deref(),
        Some("bericht-q3.pdf")
    );
    assert_eq!(parsed.attachments[0].decoded_bytes, 32);
    assert!(parsed.body.starts_with(b"See the attached report."));
    assert!(parsed
        .body
        .windows(b"<p>See the attached".len())
        .any(|window| window == b"<p>See the attached"));
}

#[test]
fn reply_chain_matches_shared_fixture() {
    let parsed = parse("reply-chain");
    assert_eq!(parsed.parts.len(), 1);
    assert!(parsed.attachments.is_empty());
    assert_eq!(
        parsed.headers.first_value("references"),
        Some(b"<root-1@example.com> <orig-1@example.com>".as_slice())
    );
    assert!(parsed.body.starts_with(b"Thanks for the update!\r\n"));
    assert!(parsed.body.ends_with(b"> All on track.\r\n\r\n"));
}

#[test]
fn unicode_attachment_matches_shared_fixture() {
    let parsed = parse("unicode-attachment");
    assert_eq!(parsed.parts.len(), 3);
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(
        parsed.attachments[0].meta.filename.as_deref(),
        Some("Übersicht 2026.csv")
    );
    assert_eq!(parsed.attachments[0].decoded_bytes, 12);
    assert_eq!(parsed.body, b"Mit Anhang.\r\n");
}

#[test]
fn utf8_quoted_matches_shared_fixture() {
    let parsed = parse("utf8-quoted");
    assert_eq!(parsed.parts.len(), 1);
    assert!(parsed.attachments.is_empty());
    assert!(parsed.body.starts_with("Grüße aus München".as_bytes()));
    assert!(parsed
        .body
        .ends_with("Zweite Zeile mit ✨ Emoji.\r\n\r\n".as_bytes()));
}
