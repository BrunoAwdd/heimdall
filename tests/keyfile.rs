mod common;

use std::fs;

use common::*;
use heimdall::crypto;
use heimdall::error::Error;
use heimdall::keyfile::{self, Format, KdfParams};
use heimdall::signature::ScopeKind;
use heimdall::verifier::TrustState;

fn private_text(env: &Env) -> String {
    fs::read_to_string(env.store.paths.private_key()).unwrap()
}

/// Rewrites the private key as the pre-0.3 plaintext format (same key).
fn downgrade_to_legacy(env: &Env) {
    let key = env.store.load_signing_key(PASS).unwrap();
    let plain = crypto::encode_private_key(&key);
    fs::write(env.store.paths.private_key(), plain.as_bytes()).unwrap();
}

#[test]
fn round_trip_and_the_unlocked_key_matches_the_public_key() {
    let env = Env::new();
    assert_eq!(env.store.key_format().unwrap(), Format::Encrypted);
    let key = env.store.load_signing_key(PASS).unwrap();
    assert_eq!(&key.verifying_key(), &env.store.load_public().unwrap());
}

#[test]
fn wrong_passphrase_fails_and_signs_nothing() {
    let env = Env::new();
    let err = env
        .store
        .load_signing_key(b"definitely the wrong one")
        .unwrap_err();
    assert!(matches!(err, Error::BadKey(_)));
    assert!(err.to_string().contains("wrong passphrase"));
    let doc = env.doc("AGENTS.md", "x\n");
    assert!(!heimdall::signature::sig_path(&doc).exists());
}

#[test]
fn the_seed_never_appears_in_the_key_file() {
    let env = Env::new();
    let key = env.store.load_signing_key(PASS).unwrap();
    let seed = key.to_bytes();
    let text = private_text(&env);
    assert!(!text.contains(&crypto::b64_encode(&seed)));
    assert!(!text.contains(&crypto::hex(&seed)));
    assert!(
        !fs::read(env.store.paths.private_key())
            .unwrap()
            .windows(32)
            .any(|w| w == seed)
    );
}

#[test]
fn every_single_byte_change_to_the_key_file_is_rejected() {
    let env = Env::new();
    let original = fs::read(env.store.paths.private_key()).unwrap();
    for i in 0..original.len() {
        let mut mutated = original.clone();
        mutated[i] ^= 0x01;
        let Ok(text) = String::from_utf8(mutated) else {
            continue;
        };
        assert!(
            keyfile::decrypt(&text, PASS).is_err(),
            "byte {i} was accepted"
        );
    }
}

#[test]
fn kdf_parameters_are_authenticated_not_just_parsed() {
    let env = Env::new();
    let text = private_text(&env);
    // Valid, canonical, but different cost: must fail on authentication.
    let tampered = text.replace("m=64 t=1 p=1", "m=65 t=1 p=1");
    assert_ne!(tampered, text);
    assert!(keyfile::decrypt(&tampered, PASS).is_err());
}

#[test]
fn absurd_kdf_costs_are_refused_without_running_them() {
    let env = Env::new();
    let text = private_text(&env);
    for (from, to) in [
        ("m=64 t=1 p=1", "m=4194304 t=1 p=1"),
        ("m=64 t=1 p=1", "m=64 t=99999 p=1"),
        ("m=64 t=1 p=1", "m=64 t=1 p=99"),
    ] {
        let start = std::time::Instant::now();
        assert!(keyfile::decrypt(&text.replace(from, to), PASS).is_err());
        assert!(
            start.elapsed().as_secs() < 2,
            "{to} was not rejected up front"
        );
    }
}

#[test]
fn the_parser_accepts_only_the_canonical_layout() {
    let env = Env::new();
    let good = private_text(&env);
    let cases = [
        good.replace('\n', "\r\n"),
        good.trim_end().to_owned(),
        format!("{good}\n"),
        good.replace("argon2id", "argon2i"),
        good.replace("v2", "v3"),
        good.replace("m=64", "m=064"),
        good.replace("kdf: ", "kdf:  "),
    ];
    for text in cases {
        assert!(keyfile::decrypt(&text, PASS).is_err());
    }
}

#[test]
fn the_unlocked_key_must_match_the_trusted_public_key() {
    let env = Env::new();
    let other = Env::new();
    fs::copy(
        other.store.paths.private_key(),
        env.store.paths.private_key(),
    )
    .unwrap();
    // Valid file, correct passphrase, but a different authority than public.key.
    let err = env.store.load_signing_key(PASS).unwrap_err();
    assert!(err.to_string().contains("does not match"));
}

#[test]
fn short_passphrases_are_refused_by_the_library_too() {
    let env = Env::uninitialized();
    assert!(env.store.init(b"", KdfParams::FAST_UNSAFE).is_err());
    assert!(
        env.store
            .init(b"too short", KdfParams::FAST_UNSAFE)
            .is_err()
    );
    assert!(!env.store.paths.private_key().exists());
}

#[test]
fn a_legacy_plaintext_key_is_never_used_to_sign() {
    let env = Env::new();
    downgrade_to_legacy(&env);
    assert_eq!(env.store.key_format().unwrap(), Format::Legacy);
    let err = env.store.load_signing_key(PASS).unwrap_err();
    assert!(err.to_string().contains("key protect"));
}

#[test]
fn migration_keeps_the_authority_and_earlier_signatures_stay_trusted() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign(&doc, ScopeKind::Path, None);
    let before = crypto::key_id(&env.store.load_public().unwrap());
    downgrade_to_legacy(&env);

    let new_pass = b"a brand new passphrase";
    let key_id = env.store.protect(new_pass, KdfParams::FAST_UNSAFE).unwrap();
    assert_eq!(key_id, before, "the authority must not change");
    assert_eq!(env.store.key_format().unwrap(), Format::Encrypted);
    assert!(
        env.store.load_signing_key(PASS).is_err(),
        "the old passphrase no longer applies"
    );
    assert!(env.store.load_signing_key(new_pass).is_ok());
    assert_eq!(
        env.verify(&doc).state,
        TrustState::Trusted,
        "pre-migration signature still verifies"
    );

    // New signatures work after unlocking.
    let fresh = env.doc("CLAUDE.md", "# more\n");
    let plan = heimdall::signature::SignPlan::new(&fresh, ScopeKind::Path, None, T0).unwrap();
    plan.write(&plan.sign(&env.store.load_signing_key(new_pass).unwrap()))
        .unwrap();
    assert_eq!(env.verify(&fresh).state, TrustState::Trusted);
}

#[test]
fn migration_leaves_no_plaintext_copy_behind() {
    let env = Env::new();
    downgrade_to_legacy(&env);
    let seed_b64 = fs::read_to_string(env.store.paths.private_key()).unwrap();
    env.store
        .protect(b"another long passphrase", KdfParams::FAST_UNSAFE)
        .unwrap();
    for dir in [&env.store.paths.data_dir, &env.store.paths.config_dir] {
        for entry in walk(dir) {
            let content = fs::read_to_string(&entry).unwrap_or_default();
            assert!(
                !content.contains(seed_b64.trim()),
                "plaintext seed found in {}",
                entry.display()
            );
        }
    }
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p))
        } else {
            out.push(p)
        }
    }
    out
}

#[test]
fn protect_refuses_an_already_encrypted_key_and_weak_passphrases() {
    let env = Env::new();
    assert!(
        env.store
            .protect(b"another long passphrase", KdfParams::FAST_UNSAFE)
            .is_err()
    );
    downgrade_to_legacy(&env);
    let before = private_text(&env);
    assert!(env.store.protect(b"short", KdfParams::FAST_UNSAFE).is_err());
    assert_eq!(
        private_text(&env),
        before,
        "a refused migration must not modify the key"
    );
}

#[test]
fn changing_the_passphrase_requires_the_current_one() {
    let env = Env::new();
    let new_pass = b"the replacement passphrase";
    assert!(
        env.store
            .change_passphrase(b"wrong wrong wrong", new_pass, KdfParams::FAST_UNSAFE)
            .is_err()
    );
    assert!(
        env.store.load_signing_key(PASS).is_ok(),
        "a failed change must leave the key untouched"
    );
    env.store
        .change_passphrase(PASS, new_pass, KdfParams::FAST_UNSAFE)
        .unwrap();
    assert!(env.store.load_signing_key(PASS).is_err());
    assert!(env.store.load_signing_key(new_pass).is_ok());
}

#[cfg(unix)]
#[test]
fn a_key_file_open_to_other_users_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    fs::set_permissions(
        env.store.paths.private_key(),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(matches!(
        env.store.load_signing_key(PASS),
        Err(Error::Refused(_))
    ));
}

#[test]
fn encrypting_twice_gives_different_files() {
    let seed = [7u8; 32];
    let a = keyfile::encrypt(&seed, PASS, KdfParams::FAST_UNSAFE).unwrap();
    let b = keyfile::encrypt(&seed, PASS, KdfParams::FAST_UNSAFE).unwrap();
    assert_ne!(a, b, "salt and nonce must be fresh");
    assert_eq!(*keyfile::decrypt(&a, PASS).unwrap(), seed);
}
