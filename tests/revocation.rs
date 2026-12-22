mod common;

use std::fs;

use common::*;
use heimdall::crypto;
use heimdall::signature::sig_path;
use heimdall::trust_store::RevokedKey;
use heimdall::verifier::{TrustState, Verifier};

#[test]
fn revoked_document_version_is_not_trusted() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# v1\n");
    env.sign_default(&doc);
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);

    let digest = crypto::sha256_hex(b"# v1\n");
    assert!(
        env.store
            .revoke_document(&env.key(), &digest, "AGENTS.md", T0)
            .unwrap()
    );
    let report = env.verify(&doc);
    assert_eq!(report.state, TrustState::Revoked);
    assert_eq!(report.state.exit_code(), 13);
}

#[test]
fn revoking_twice_is_idempotent() {
    let env = Env::new();
    let digest = crypto::sha256_hex(b"x");
    assert!(
        env.store
            .revoke_document(&env.key(), &digest, "a", T0)
            .unwrap()
    );
    assert!(
        !env.store
            .revoke_document(&env.key(), &digest, "a", T0)
            .unwrap()
    );
    assert_eq!(env.store.load_revocations().unwrap().documents.len(), 1);
}

#[test]
fn a_new_version_is_not_covered_by_the_old_revocation() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# v1\n");
    env.sign_default(&doc);
    env.store
        .revoke_document(&env.key(), &crypto::sha256_hex(b"# v1\n"), "AGENTS.md", T0)
        .unwrap();
    fs::write(&doc, "# v2\n").unwrap();
    env.sign_default(&doc);
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
}

#[test]
fn revocation_follows_the_content_across_locations() {
    let env = Env::new();
    let a = env.doc("a/AGENTS.md", "# same\n");
    let b = env.doc("b/AGENTS.md", "# same\n");
    env.sign_default(&a);
    env.sign_default(&b);
    env.store
        .revoke_document(&env.key(), &crypto::sha256_hex(b"# same\n"), "a", T0)
        .unwrap();
    assert_eq!(env.verify(&a).state, TrustState::Revoked);
    assert_eq!(env.verify(&b).state, TrustState::Revoked);
}

#[test]
fn revoked_authority_invalidates_everything_it_signed() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    let sig = env.sign_default(&doc);
    let mut rev = env.store.load_revocations().unwrap();
    rev.keys.push(RevokedKey {
        key_id: sig.key_id,
        revoked_at: T0,
    });
    env.store.save_revocations(&rev).unwrap();
    env.reseal();
    assert_eq!(env.verify(&doc).state, TrustState::Revoked);
}

#[test]
fn tampering_is_reported_before_revocation() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# v1\n");
    env.sign_default(&doc);
    env.store
        .revoke_document(&env.key(), &crypto::sha256_hex(b"# v1\n"), "x", T0)
        .unwrap();
    fs::write(&doc, "# changed\n").unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Tampered);
}

#[test]
fn unreadable_revocation_list_fails_closed() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign_default(&doc);
    // Bad content is rejected by the parser itself (independent of the manifest)
    // and the store refuses to seal it, so it can never become trusted.
    for text in ["{ not json", r#"{"version":2}"#] {
        fs::write(env.store.paths.revocations(), text).unwrap();
        assert!(env.store.load_revocations().is_err());
        assert!(env.store.seal(&env.key()).is_err());
        assert!(Verifier::from_store(&env.store, T0).is_err());
    }
    let _ = sig_path(&doc);
}

#[test]
fn misspelled_or_malformed_revocation_entries_fail_closed() {
    let env = Env::new();
    let good_id = format!("sha256:{}", "a".repeat(64));
    let cases = [
        r#"{"version":1,"key":[{"key_id":"x","revoked_at":1}]}"#.to_owned(),
        r#"{"version":1,"keys":[{"keyid":"x","revoked_at":1}]}"#.to_owned(),
        r#"{"keys":[]}"#.to_owned(),
        r#"{"version":1,"keys":[{"key_id":"sha256:short","revoked_at":1}]}"#.to_owned(),
        format!(
            r#"{{"version":1,"documents":[{{"digest":"{}","path":"x","revoked_at":1}}]}}"#,
            good_id.to_uppercase()
        ),
        format!(
            r#"{{"version":1,"documents":[{{"digest":"{good_id}","path":"x","revoked_at":1,"extra":true}}]}}"#
        ),
    ];
    for text in cases {
        fs::write(env.store.paths.revocations(), &text).unwrap();
        assert!(env.store.load_revocations().is_err(), "accepted: {text}");
        assert!(env.store.seal(&env.key()).is_err(), "sealed: {text}");
        assert!(
            Verifier::from_store(&env.store, T0).is_err(),
            "accepted: {text}"
        );
    }
    let ok = format!(r#"{{"version":1,"keys":[{{"key_id":"{good_id}","revoked_at":1}}]}}"#);
    fs::write(env.store.paths.revocations(), ok).unwrap();
    env.reseal();
    assert!(Verifier::from_store(&env.store, T0).is_ok());
}
