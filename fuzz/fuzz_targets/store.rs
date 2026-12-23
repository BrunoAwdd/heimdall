//! The files of the trust store and of a bundle. The first byte selects one.
#![no_main]
use heimdall::anchor::Anchor;
use heimdall::config::Config;
use heimdall::crypto;
use heimdall::manifest::Manifest;
use heimdall::publisher::{Publisher, SigstoreRoot};
use heimdall::trust_store::Revocations;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u8, &str)| {
    let (kind, text) = input;
    match kind % 7 {
        0 => {
            if let Ok(m) = Manifest::parse(text) {
                assert_eq!(m.to_text(), text);
            }
        }
        1 => {
            if let Ok(key) = crypto::decode_public_key(text) {
                let spelling = crypto::encode_public_key(&key);
                assert_eq!(spelling.trim_end(), text.trim_end_matches('\n'));
            }
        }
        2 => {
            if let Ok(p) = Publisher::parse("name", text) {
                let again = Publisher::parse("name", &p.to_text().unwrap());
                assert_eq!(again.unwrap(), p);
            }
        }
        3 => drop(SigstoreRoot::parse(text)),
        4 => drop(serde_json::from_str::<Revocations>(text)),
        5 => drop(Anchor::parse(text)),
        _ => drop(Config::parse(text)),
    }
});
