//! Hostile documents and settings: no input may stop the scan or leave the
//! frame of a review.
#![no_main]
use std::path::Path;

use heimdall::verifier::{Report, TrustState};
use heimdall::{active, diff, references, review, rules};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    rules::scan(text);
    rules::scan_code(text);
    references::find(text);
    for file in ["settings.json", "config.toml", ".mcp.json"] {
        let _ = active::entries(Path::new(file), text);
        let _ = active::fingerprint(Path::new(file), text);
    }
    let half = (0..=text.len() / 2)
        .rev()
        .find(|i| text.is_char_boundary(*i));
    let (old, new) = text.split_at(half.unwrap_or(0));
    diff::lines(old, new, 50);

    let document = Path::new("/nonexistent/AGENTS.md");
    let trust = Report::new(document, TrustState::Unsigned, "");
    if let Ok(r) = review::review("/nonexistent/AGENTS.md", text.as_bytes(), &trust) {
        // Every line of the document is numbered, between the two marks.
        let mark = |side: &str| {
            let digest = &r.review.digest;
            format!("<<<HEIMDALL-UNTRUSTED-DOCUMENT-{side} {digest}>>>")
        };
        let (begin, end) = (mark("BEGIN"), mark("END"));
        let lines: Vec<&str> = r.framed.lines().collect();
        let first = lines.iter().position(|l| *l == begin).unwrap();
        let last = lines.iter().position(|l| *l == end).unwrap();
        for (i, line) in lines[first + 1..last].iter().enumerate() {
            assert!(line.starts_with(&format!("{:>4}| ", i + 1)));
        }
        assert_eq!(last, lines.len() - 3);
        let hidden = |c: char| c.is_control() && !matches!(c, '\n' | '\t');
        assert!(!r.framed.contains(hidden));
    }
});
