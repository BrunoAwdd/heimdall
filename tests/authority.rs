mod common;

use std::fs;
use std::process::Command;

use common::*;
use heimdall::crypto;
use heimdall::error::Error;
use heimdall::verifier::TrustState;

fn pubkey_text(env: &Env) -> String {
    fs::read_to_string(env.store.paths.public_key()).unwrap()
}

fn key_id(env: &Env) -> String {
    crypto::key_id(&env.store.load_public().unwrap())
}

/// `env` trusts `colleague`, and a document signed by them exists.
fn with_colleague() -> (Env, Env, std::path::PathBuf) {
    let env = Env::new();
    let colleague = Env::new();
    let doc = env.doc("AGENTS.md", "# shared rules\n");
    colleague.sign_default(&doc);
    assert_eq!(env.verify(&doc).state, TrustState::UnknownSigner);
    env.store
        .add_authority(&env.key(), "colleague", &pubkey_text(&colleague))
        .unwrap();
    (env, colleague, doc)
}

#[test]
fn adding_an_authority_makes_its_documents_trusted_and_reseals() {
    let env = Env::new();
    let colleague = Env::new();
    let doc = env.doc("AGENTS.md", "# shared rules\n");
    colleague.sign_default(&doc);
    let before = env.store.integrity().unwrap().sequence;

    let id = env
        .store
        .add_authority(&env.key(), "colleague", &pubkey_text(&colleague))
        .unwrap();
    assert_eq!(id, key_id(&colleague));
    assert!(
        env.store
            .paths
            .authorities_dir()
            .join("colleague.pub")
            .exists()
    );
    assert_eq!(env.store.integrity().unwrap().sequence, before + 1);
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
}

#[test]
fn add_refuses_duplicates_bad_names_bad_keys_and_revoked_keys() {
    let (env, colleague, _) = with_colleague();
    let key = env.key();

    // Already trusted: the local key and the colleague, under any name.
    for text in [pubkey_text(&env), pubkey_text(&colleague)] {
        assert!(matches!(
            env.store.add_authority(&key, "again", &text),
            Err(Error::Refused(_))
        ));
    }
    // Existing name.
    let third = Env::new();
    assert!(
        env.store
            .add_authority(&key, "colleague", &pubkey_text(&third))
            .is_err()
    );
    assert!(
        env.store
            .add_authority(&key, "colleague.pub", &pubkey_text(&third))
            .is_err()
    );
    // Names that could escape the directory or break the manifest.
    for bad in [
        "",
        ".pub",
        "../x",
        "a/b",
        "with space",
        "new\nline",
        &"x".repeat(200),
    ] {
        assert!(
            env.store
                .add_authority(&key, bad, &pubkey_text(&third))
                .is_err(),
            "accepted name {bad:?}"
        );
    }
    // Not a key.
    assert!(
        env.store
            .add_authority(&key, "junk", "not a key\n")
            .is_err()
    );
    // A revoked key.
    env.store.revoke_key(&key, &key_id(&third), T0).unwrap();
    assert!(
        env.store
            .add_authority(&key, "third", &pubkey_text(&third))
            .is_err()
    );
    assert!(env.store.integrity().is_ok());
}

#[test]
fn authority_changes_refuse_to_build_on_a_tampered_store() {
    let env = Env::new();
    let key = env.key();
    fs::write(
        env.store.paths.authorities_dir().join("evil.pub"),
        pubkey_text(&Env::new()),
    )
    .unwrap();
    let other = Env::new();
    assert!(matches!(
        env.store.add_authority(&key, "ok", &pubkey_text(&other)),
        Err(Error::StoreIntegrity(_))
    ));
    assert!(!env.store.paths.authorities_dir().join("ok.pub").exists());
    assert!(matches!(
        env.store.remove_authority(&key, "evil"),
        Err(Error::StoreIntegrity(_))
    ));
    assert!(matches!(
        env.store.revoke_key(&key, &key_id(&other), T0),
        Err(Error::StoreIntegrity(_))
    ));
    // Nothing re-sealed over the tampering.
    assert!(env.store.integrity().is_err());
}

#[test]
fn removing_an_authority_by_name_or_by_key_id() {
    let (env, colleague, doc) = with_colleague();
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
    let id = env.store.remove_authority(&env.key(), "colleague").unwrap();
    assert_eq!(id, key_id(&colleague));
    assert!(env.store.integrity().is_ok());
    assert_eq!(env.verify(&doc).state, TrustState::UnknownSigner);

    env.store
        .add_authority(&env.key(), "again", &pubkey_text(&colleague))
        .unwrap();
    env.store
        .remove_authority(&env.key(), &key_id(&colleague))
        .unwrap();
    assert!(!env.store.paths.authorities_dir().join("again.pub").exists());
    assert!(env.store.integrity().is_ok());
}

#[test]
fn the_local_authority_cannot_be_removed_and_unknown_selectors_fail() {
    let (env, _, _) = with_colleague();
    let key = env.key();
    assert!(env.store.remove_authority(&key, &key_id(&env)).is_err());
    assert!(env.store.remove_authority(&key, "nobody").is_err());
    assert!(
        env.store
            .remove_authority(&key, "../../public.key")
            .is_err()
    );
    assert!(env.store.paths.public_key().exists());
    assert!(env.store.integrity().is_ok());
}

#[test]
fn revoking_a_key_revokes_what_it_signed_only() {
    let (env, colleague, doc) = with_colleague();
    let mine = env.doc("mine/AGENTS.md", "# mine\n");
    env.sign_default(&mine);
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);

    assert!(
        env.store
            .revoke_key(&env.key(), &key_id(&colleague), T0)
            .unwrap()
    );
    assert!(
        !env.store
            .revoke_key(&env.key(), &key_id(&colleague), T0)
            .unwrap()
    );
    assert!(env.store.integrity().is_ok());
    assert_eq!(env.verify(&doc).state, TrustState::Revoked);
    assert_eq!(env.verify(&mine).state, TrustState::Trusted);
}

#[test]
fn revoke_key_rejects_anything_that_is_not_a_key_id() {
    let env = Env::new();
    for bad in [
        "",
        "colleague",
        "sha256:short",
        "SHA256:abc",
        &format!("sha256:{}", "G".repeat(64)),
    ] {
        assert!(env.store.revoke_key(&env.key(), bad, T0).is_err(), "{bad}");
    }
    assert!(env.store.load_revocations().unwrap().keys.is_empty());
}

#[test]
fn listing_shows_the_local_authority_first() {
    let (env, colleague, _) = with_colleague();
    let list = env.store.list_authorities().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name, None);
    assert_eq!(list[0].key_id, key_id(&env));
    assert_eq!(list[1].name.as_deref(), Some("colleague.pub"));
    assert_eq!(list[1].key_id, key_id(&colleague));
}

// ---- Through the real binary. ----------------------------------------------

fn run(env: &Env, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_heim"))
        .args(args)
        .current_dir(&env.work)
        .env("HOME", &env.home)
        .env_remove("APPDATA")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap()
}

#[test]
fn cli_authority_list_works_without_a_terminal() {
    let (env, colleague, _) = with_colleague();
    let out = run(&env, &["authority", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["store_integrity_ok"], true);
    assert_eq!(v["authorities"].as_array().unwrap().len(), 2);
    assert_eq!(v["authorities"][1]["key_id"], key_id(&colleague));
    assert_eq!(v["authorities"][1]["revoked"], false);
}

#[test]
fn cli_authority_changes_and_key_revocation_need_a_terminal() {
    let env = Env::new();
    let other = Env::new();
    let pubfile = env.work.join("other.pub");
    fs::write(&pubfile, pubkey_text(&other)).unwrap();
    let before = fs::read(env.store.paths.manifest()).unwrap();

    for args in [
        vec!["authority", "add", pubfile.to_str().unwrap()],
        vec!["authority", "remove", "other"],
        vec!["revoke", "--key", &key_id(&other)],
    ] {
        let out = run(&env, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
    }
    assert_eq!(fs::read(env.store.paths.manifest()).unwrap(), before);
    assert!(!env.store.paths.authorities_dir().join("other.pub").exists());
}

#[test]
fn cli_revoke_needs_exactly_one_target() {
    let env = Env::new();
    assert_eq!(run(&env, &["revoke"]).status.code(), Some(2));
    assert_eq!(
        run(&env, &["revoke", "AGENTS.md", "--key", &key_id(&env)])
            .status
            .code(),
        Some(2)
    );
}
