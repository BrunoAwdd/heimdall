mod common;

use std::fs;

use common::*;
use heimdall::signature::{ScopeKind, sig_path};
use heimdall::verifier::TrustState;

#[test]
fn path_scope_is_bound_to_the_location() {
    let env = Env::new();
    let doc = env.doc("proj1/AGENTS.md", "# rules\n");
    env.sign(&doc, ScopeKind::Path, None);
    let moved = env.doc("proj2/AGENTS.md", "# rules\n");
    fs::copy(sig_path(&doc), sig_path(&moved)).unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
    let report = env.verify(&moved);
    assert_eq!(report.state, TrustState::ScopeMismatch);
    assert_eq!(report.state.exit_code(), 15);
}

#[test]
fn path_scope_is_bound_to_the_file_name() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign(&doc, ScopeKind::Path, None);
    let renamed = env.work.join("CLAUDE.md");
    fs::copy(&doc, &renamed).unwrap();
    fs::copy(sig_path(&doc), sig_path(&renamed)).unwrap();
    assert_eq!(env.verify(&renamed).state, TrustState::ScopeMismatch);
}

#[test]
fn name_scope_travels_with_the_file_name_only() {
    let env = Env::new();
    let doc = env.doc("proj1/AGENTS.md", "# rules\n");
    env.sign(&doc, ScopeKind::Name, None);
    let moved = env.doc("proj2/AGENTS.md", "# rules\n");
    fs::copy(sig_path(&doc), sig_path(&moved)).unwrap();
    assert_eq!(env.verify(&moved).state, TrustState::Trusted);

    let renamed = env.doc("proj2/CLAUDE.md", "# rules\n");
    fs::copy(sig_path(&doc), sig_path(&renamed)).unwrap();
    assert_eq!(env.verify(&renamed).state, TrustState::ScopeMismatch);
}

#[cfg(unix)]
#[test]
fn path_scope_resolves_symlinked_directories() {
    let env = Env::new();
    let doc = env.doc("real/AGENTS.md", "# rules\n");
    env.sign(&doc, ScopeKind::Path, None);
    std::os::unix::fs::symlink(env.work.join("real"), env.work.join("link")).unwrap();
    // Same file reached through a symlinked directory: still the same document.
    assert_eq!(
        env.verify(&env.work.join("link/AGENTS.md")).state,
        TrustState::Trusted
    );
}

#[test]
fn authorization_expires() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    let sig = env.sign(&doc, ScopeKind::Path, Some(1));
    let expires = sig.expires_at.unwrap();
    assert_eq!(expires, T0 + 86_400);
    assert_eq!(
        env.verifier_at(expires - 1).verify(&doc).state,
        TrustState::Trusted
    );
    let report = env.verifier_at(expires).verify(&doc);
    assert_eq!(report.state, TrustState::Expired);
    assert_eq!(report.state.exit_code(), 14);
    assert_eq!(
        env.verifier_at(expires + 10_000).verify(&doc).state,
        TrustState::Expired
    );
}

#[test]
fn extending_the_expiry_by_editing_the_sig_breaks_it() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    let sig = env.sign(&doc, ScopeKind::Path, Some(1));
    let text = read_sig(&doc).replace(
        &format!("expires-at: {}", sig.expires_at.unwrap()),
        "expires-at: none",
    );
    fs::write(sig_path(&doc), text).unwrap();
    assert_eq!(
        env.verifier_at(T0 + 999_999).verify(&doc).state,
        TrustState::Tampered
    );
}

#[test]
fn huge_expiry_is_refused_instead_of_overflowing() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "x\n");
    assert!(heimdall::signature::SignPlan::new(&doc, ScopeKind::Path, Some(u64::MAX), T0).is_err());
}

#[cfg(unix)]
#[test]
fn file_symlink_in_another_place_cannot_borrow_the_authorization() {
    let env = Env::new();
    let signed = env.doc("repoA/AGENTS.md", "# rules\n");
    env.sign(&signed, ScopeKind::Path, None);
    fs::create_dir_all(env.work.join("repoB")).unwrap();
    let link = env.work.join("repoB/CLAUDE.md");
    std::os::unix::fs::symlink(&signed, &link).unwrap();
    fs::copy(sig_path(&signed), sig_path(&link)).unwrap();
    assert_eq!(env.verify(&link).state, TrustState::ScopeMismatch);

    // Same name, different repository: also refused.
    let link2 = env.work.join("repoB/AGENTS.md");
    std::os::unix::fs::symlink(&signed, &link2).unwrap();
    fs::copy(sig_path(&signed), sig_path(&link2)).unwrap();
    assert_eq!(env.verify(&link2).state, TrustState::ScopeMismatch);
}

#[test]
fn relative_bare_file_names_can_be_signed_and_verified() {
    let env = Env::new();
    env.doc("AGENTS.md", "# rules\n");
    let prev = std::env::current_dir().unwrap();
    std::env::set_current_dir(&env.work).unwrap();
    let plan = heimdall::signature::SignPlan::new(
        std::path::Path::new("AGENTS.md"),
        ScopeKind::Path,
        None,
        T0,
    )
    .unwrap();
    let key = env.store.load_signing_key(PASS).unwrap();
    plan.write(&plan.sign(&key)).unwrap();
    let state = env
        .verifier_at(T0 + 1)
        .verify(std::path::Path::new("AGENTS.md"))
        .state;
    std::env::set_current_dir(prev).unwrap();
    assert_eq!(state, TrustState::Trusted);
}
