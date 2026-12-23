//! The optional root-owned anchor. Library tests point it at a temporary folder
//! with the current user (Unix) or the generated commands (Windows) standing in
//! for root; the real system anchor is never created or changed.

mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use heimdall::anchor::{Anchor, AnchorSource};
use heimdall::error::Error;
use heimdall::platform::Guard;
use heimdall::trust_store::AnchorStatus;
use heimdall::verifier::{TrustState, Verifier};

/// An anchor location inside `env`'s temporary folder, not yet written.
fn source(env: &Env) -> AnchorSource {
    let dir = env.tmp.path().join("anchor-dir");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    let owner = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::metadata(&dir).unwrap().uid()
    };
    #[cfg(not(unix))]
    let owner = 0;
    AnchorSource {
        path: dir.join("anchor"),
        guard: Guard { owner, top: dir },
    }
}

/// Puts `anchor` in place the way the operator would be the owner of it.
/// `false` when this machine cannot (Windows without elevation).
#[cfg(unix)]
fn put(source: &AnchorSource, anchor: &Anchor) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::write(&source.path, anchor.render()).unwrap();
    fs::set_permissions(&source.path, fs::Permissions::from_mode(0o644)).unwrap();
    true
}

#[cfg(windows)]
fn put(source: &AnchorSource, anchor: &Anchor) -> bool {
    // Beside the anchor folder, whose permissions the script changes.
    let folder = source.path.parent().unwrap();
    let script = folder.parent().unwrap().join("put.ps1");
    fs::write(&script, source.commands(anchor)).unwrap();
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .output()
        .unwrap();
    let loaded = source.load();
    if loaded.is_err() && std::env::var_os("CI").is_none() {
        eprintln!("skipped: creating an anchor needs an elevated prompt");
        return false;
    }
    assert_eq!(
        loaded.unwrap().as_ref(),
        Some(anchor),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

/// The anchor that matches the store of `env` as it is now.
fn current(env: &Env) -> Anchor {
    let m = env.store.integrity().unwrap();
    Anchor::default().with(&m.authority, m.sequence)
}

/// An initialized store with a signed document and a matching anchor in force.
fn anchored() -> Option<(Env, AnchorSource, PathBuf)> {
    let mut env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign_default(&doc);
    let source = source(&env);
    env.store.paths.anchor = Some(source.clone());
    put(&source, &current(&env)).then_some((env, source, doc))
}

fn refusal(env: &Env) -> String {
    match Verifier::from_store(&env.store, T0 + 1) {
        Err(e @ Error::Anchor(_)) => e.to_string(),
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(_) => panic!("the store was accepted"),
    }
}

#[test]
fn without_an_anchor_nothing_changes() {
    let mut env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign_default(&doc);
    env.store.paths.anchor = Some(source(&env));
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
    assert_eq!(env.store.anchor_status(), AnchorStatus::Absent);
}

#[test]
fn a_matching_anchor_keeps_documents_trusted() {
    let Some((env, _, doc)) = anchored() else {
        return;
    };
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
    assert!(matches!(
        env.store.anchor_status(),
        AnchorStatus::Active {
            behind_by: 0,
            min_sequence: Some(_)
        }
    ));
}

#[test]
fn a_replaced_authority_is_refused() {
    let Some((env, source, _)) = anchored() else {
        return;
    };
    // A complete, self-consistent store of someone else's key: exactly what the
    // manifest alone cannot tell apart.
    let mut other = Env::new();
    other.store.paths.anchor = Some(source);
    assert!(other.store.integrity().is_ok());
    assert!(refusal(&other).contains("replaced"));
    // The original is still fine.
    assert!(Verifier::from_store(&env.store, T0 + 1).is_ok());
}

#[test]
fn a_rolled_back_store_is_refused() {
    let Some((env, source, doc)) = anchored() else {
        return;
    };
    let paths = env.store.paths.clone();
    let manifest = fs::read(paths.manifest()).unwrap();
    let revocations = fs::read(paths.revocations()).unwrap();

    let key = env.key();
    let digest = env.verify(&doc).digest.unwrap();
    env.store
        .revoke_document(&key, &digest, "AGENTS.md", T0)
        .unwrap();
    // Until the anchor is raised, the previous version is still allowed.
    assert!(matches!(
        env.store.anchor_status(),
        AnchorStatus::Active { behind_by: 1, .. }
    ));
    assert!(put(&source, &current(&env)));
    assert_eq!(env.verify(&doc).state, TrustState::Revoked);

    fs::write(paths.manifest(), manifest).unwrap();
    fs::write(paths.revocations(), revocations).unwrap();
    assert!(env.store.integrity().is_ok(), "the old state is consistent");
    assert!(refusal(&env).contains("rolled back"));
    assert!(matches!(env.store.anchor_status(), AnchorStatus::Failed(_)));
    assert!(env.store.export_bundle(&env.tmp.path().join("b")).is_err());
    // Sealing again would push the old revocation list past the anchor.
    assert!(matches!(env.store.seal(&key), Err(Error::Anchor(_))));
}

#[test]
fn a_store_without_its_history_is_not_sealed() {
    let Some((env, _, _)) = anchored() else {
        return;
    };
    fs::remove_file(env.store.paths.manifest()).unwrap();
    assert!(matches!(env.store.seal(&env.key()), Err(Error::Anchor(_))));
    assert!(!env.store.paths.manifest().exists());
}

#[test]
fn a_broken_anchor_is_an_error_not_a_fallback() {
    let Some((env, source, _)) = anchored() else {
        return;
    };
    let good = fs::read_to_string(&source.path).unwrap();
    for bad in ["", "nonsense", "authority = []\n"] {
        fs::write(&source.path, bad).unwrap();
        refusal(&env);
    }
    fs::write(&source.path, good).unwrap();
    assert!(Verifier::from_store(&env.store, T0 + 1).is_ok());

    fs::remove_file(&source.path).unwrap();
    fs::create_dir(&source.path).unwrap();
    refusal(&env);
}

#[cfg(unix)]
#[test]
fn an_anchor_others_could_change_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mode = |p: &std::path::Path, m| {
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    };

    let Some((mut env, source, _)) = anchored() else {
        return;
    };
    let dir = source.path.parent().unwrap().to_owned();
    for writable in [0o664, 0o646] {
        mode(&source.path, writable);
        assert!(refusal(&env).contains("writable"));
    }
    mode(&source.path, 0o644);
    mode(&dir, 0o775);
    assert!(refusal(&env).contains("writable"));
    mode(&dir, 0o755);

    let mut wrong_owner = source.clone();
    wrong_owner.guard.owner += 1;
    env.store.paths.anchor = Some(wrong_owner);
    assert!(refusal(&env).contains("owned by user"));
    env.store.paths.anchor = Some(source.clone());

    let real = dir.join("real");
    fs::rename(&source.path, &real).unwrap();
    symlink(&real, &source.path).unwrap();
    assert!(refusal(&env).contains("not a plain file"));
}

#[cfg(windows)]
#[test]
fn an_anchor_others_could_change_is_refused() {
    // A file as any user would create it.
    let mut env = Env::new();
    let plain = source(&env);
    fs::write(&plain.path, current(&env).render()).unwrap();
    env.store.paths.anchor = Some(plain);
    refusal(&env);

    // A properly made one that was then opened to all users.
    let Some((env, source, _)) = anchored() else {
        return;
    };
    let status = std::process::Command::new("icacls")
        .arg(&source.path)
        .args(["/grant", "*S-1-5-32-545:(W)"])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(refusal(&env).contains("S-1-5-32-545"));
}

#[cfg(unix)]
#[test]
fn the_printed_commands_produce_an_accepted_anchor() {
    let env = Env::new();
    let source = source(&env);
    let anchor = current(&env);
    // As the current user: the same commands without `sudo` and `chown`.
    let script: String = source
        .commands(&anchor)
        .lines()
        .filter(|l| !l.starts_with("sudo chown "))
        .map(|l| format!("{}\n", l.strip_prefix("sudo ").unwrap_or(l)))
        .collect();
    // Twice: creating, then replacing what is there.
    for _ in 0..2 {
        let status = std::process::Command::new("sh")
            .args(["-eu", "-c", &script])
            .status()
            .unwrap();
        assert!(status.success(), "{script}");
        assert_eq!(source.load().unwrap(), Some(anchor.clone()));
    }
}

#[test]
fn the_system_anchor_has_a_fixed_location() {
    let system = AnchorSource::system().unwrap();
    assert!(system.path.is_absolute());
    assert!(
        system
            .path
            .ends_with(std::path::Path::new("heimdall").join("anchor"))
    );
}

/// These run the real program, so they read this machine's anchor and assume
/// there is none, like the other command-line tests.
#[test]
fn the_cli_reports_a_machine_without_an_anchor() {
    let env = Env::new();
    let heim = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_heim"))
            .args(args)
            .current_dir(&env.work)
            .env("HOME", &env.home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("APPDATA")
            .output()
            .unwrap()
    };
    let json = |args: &[&str]| -> serde_json::Value {
        serde_json::from_slice(&heim(args).stdout).unwrap()
    };

    let status = json(&["--json", "status"]);
    assert_eq!(status["anchor"]["mode"], "none");

    let out = heim(&["--json", "anchor"]);
    assert_eq!(out.status.code(), Some(0));
    let anchor: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(anchor["state"], "none");
    let key_id = status["key_id"].as_str().unwrap();
    assert!(anchor["commands"].as_str().unwrap().contains(key_id));
}
