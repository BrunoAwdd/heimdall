//! The test vectors of docs/SPEC.md (`tests/fixtures/spec`): the states heim
//! gives, and that the files are what this code writes, byte for byte.
//!
//! `HEIM_WRITE_VECTORS=1 cargo test --test spec what_heim_writes` writes them again.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use common::*;
use ed25519_dalek::SigningKey;
use heimdall::crypto;
use heimdall::manifest::{Manifest, Snapshot};
use heimdall::signature::{Cover, Scope, SigFile};
use heimdall::trust_store::TrustStore;
use heimdall::verifier::Verifier;
use serde_json::{Value, json};

const NOW: u64 = 1_800_000_000;
const TEXT: &str = "# Example\n\nAnswer in one sentence.\n";
const SCRIPT: &str = "echo example\n";

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/spec")
}

/// Public: these keys are in the specification.
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn signed(by: &SigningKey, text: &str, change: impl FnOnce(&mut SigFile)) -> SigFile {
    let mut sig = SigFile {
        scope: Scope::Name("SKILL.md".into()),
        digest: crypto::sha256_hex(text.as_bytes()),
        key_id: crypto::key_id(&by.verifying_key()),
        issued_at: 1_700_000_000,
        expires_at: None,
        covers: Vec::new(),
        signature: [0; 64],
    };
    change(&mut sig);
    sig.signature = crypto::sign(by, &sig.signed_message());
    sig
}

/// S + L: the same signature in a spelling that a lax verifier accepts.
fn other_spelling(signature: &mut [u8; 64]) {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0;
    for (s, l) in signature[32..].iter_mut().zip(L) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
}

/// Path below the folder of the vectors, and content.
type Files = BTreeMap<String, Vec<u8>>;

fn vectors() -> Files {
    let (own, team, stranger, revoked) = (key(1), key(2), key(3), key(4));
    let mut files = Files::new();
    let mut cases = Vec::new();
    let mut revoked_digests = Vec::new();
    let mut case = |name: &str, state: &str, why: &str, text: &str, sig: Option<String>| {
        files.insert(format!("cases/{name}/SKILL.md"), text.into());
        if let Some(sig) = sig {
            files.insert(format!("cases/{name}/SKILL.md.sig"), sig.into());
        }
        cases.push(
            json!({ "document": format!("cases/{name}/SKILL.md"), "state": state, "why": why }),
        );
    };
    let plain = |by: &SigningKey| signed(by, TEXT, |_| {}).to_text();
    let good = plain(&own);
    let script = Cover {
        path: "scripts/run.sh".into(),
        digest: crypto::sha256_hex(SCRIPT.as_bytes()),
    };
    let with_script = signed(&own, TEXT, |s| s.covers = vec![script]).to_text();

    case(
        "trusted",
        "TRUSTED",
        "every check passes",
        TEXT,
        Some(good.clone()),
    );
    case(
        "trusted-other-authority",
        "TRUSTED",
        "signed by a key in authorities/",
        TEXT,
        Some(plain(&team)),
    );
    let later = signed(&own, TEXT, |s| s.expires_at = Some(4_102_444_800));
    case(
        "trusted-not-expired",
        "TRUSTED",
        "expires in 2100",
        TEXT,
        Some(later.to_text()),
    );
    case(
        "trusted-covers",
        "TRUSTED",
        "version 2, the covered file matches",
        TEXT,
        Some(with_script.clone()),
    );

    case("unsigned", "UNSIGNED", "there is no .sig file", TEXT, None);
    case(
        "tampered-document",
        "TAMPERED",
        "one more line in the document",
        &format!("{TEXT}More.\n"),
        Some(good.clone()),
    );
    case(
        "tampered-header",
        "TAMPERED",
        "issued-at is not what was signed",
        TEXT,
        Some(good.replace("1700000000", "1700000001")),
    );
    case(
        "tampered-covered-file",
        "TAMPERED",
        "the covered file changed",
        TEXT,
        Some(with_script.clone()),
    );
    case(
        "tampered-covered-file-missing",
        "TAMPERED",
        "the covered file is gone",
        TEXT,
        Some(with_script),
    );
    let mut spelling = signed(&own, TEXT, |_| {});
    other_spelling(&mut spelling.signature);
    case(
        "tampered-malleable",
        "TAMPERED",
        "S of the signature is not reduced (RFC 8032, 5.1.7)",
        TEXT,
        Some(spelling.to_text()),
    );
    let mut domain = signed(&own, TEXT, |_| {});
    let message = domain.signed_message();
    domain.signature = crypto::sign(&own, &message[crypto::DOMAIN.len()..]);
    case(
        "tampered-no-domain",
        "TAMPERED",
        "signed without the domain prefix",
        TEXT,
        Some(domain.to_text()),
    );

    case(
        "unknown-signer",
        "UNKNOWN_SIGNER",
        "a valid signature by a key that is not in the bundle",
        TEXT,
        Some(plain(&stranger)),
    );
    case(
        "unknown-signer-first",
        "UNKNOWN_SIGNER",
        "the document changed too, but the signer is judged first",
        "Other.\n",
        Some(plain(&stranger)),
    );

    case(
        "revoked-key",
        "REVOKED",
        "the signer is in revocations.json",
        TEXT,
        Some(plain(&revoked)),
    );
    let old = "# Old version\n";
    revoked_digests.push(crypto::sha256_hex(old.as_bytes()));
    case(
        "revoked-document",
        "REVOKED",
        "the digest of the document is in revocations.json",
        old,
        Some(signed(&own, old, |_| {}).to_text()),
    );
    let withdrawn = signed(&own, TEXT, |s| s.issued_at = 1_600_000_000);
    revoked_digests.push(withdrawn.id());
    case(
        "revoked-authorization",
        "REVOKED",
        "the id of this signature is in revocations.json; the document is not",
        TEXT,
        Some(withdrawn.to_text()),
    );
    let both = signed(&own, old, |s| s.expires_at = Some(1_700_000_001));
    case(
        "revoked-first",
        "REVOKED",
        "expired too, but revocation is judged first",
        old,
        Some(both.to_text()),
    );

    let expired = |s: &mut SigFile| s.expires_at = Some(1_700_000_001);
    case(
        "expired",
        "EXPIRED",
        "expires-at is in the past",
        TEXT,
        Some(signed(&own, TEXT, expired).to_text()),
    );
    let other_name = |s: &mut SigFile| s.scope = Scope::Name("AGENTS.md".into());
    case(
        "scope-name",
        "SCOPE_MISMATCH",
        "signed for another file name",
        TEXT,
        Some(signed(&own, TEXT, other_name).to_text()),
    );
    let other_path = |s: &mut SigFile| s.scope = Scope::Path("/example/SKILL.md".into());
    case(
        "scope-path",
        "SCOPE_MISMATCH",
        "signed for another place",
        TEXT,
        Some(signed(&own, TEXT, other_path).to_text()),
    );

    let signature = good.lines().last().unwrap().to_owned();
    for (name, why, sig) in [
        ("crlf", "CR in the file", good.replace('\n', "\r\n")),
        (
            "no-final-newline",
            "the last line does not end",
            good.trim_end().to_owned(),
        ),
        (
            "extra-line",
            "a line after the signature",
            format!("{good}note: x\n"),
        ),
        (
            "version",
            "a version that does not exist",
            good.replace(" v1\n", " v3\n"),
        ),
        (
            "version-without-covers",
            "version 2 without a covers line",
            good.replace(" v1\n", " v2\n"),
        ),
        (
            "purpose",
            "another purpose",
            good.replace("agent-instructions", "release"),
        ),
        (
            "order",
            "two fields change places",
            good.replace(
                "issued-at: 1700000000\nexpires-at: none",
                "expires-at: none\nissued-at: 1700000000",
            ),
        ),
        (
            "integer",
            "a number with a leading zero",
            good.replace("1700000000", "01700000000"),
        ),
        (
            "relative-path",
            "a path scope that is not absolute",
            good.replace("name:SKILL.md", "path:SKILL.md"),
        ),
        (
            "base64",
            "base64 without its padding",
            good.replace(&signature, signature.trim_end_matches('=')),
        ),
        ("empty", "an empty file", String::new()),
    ] {
        assert_ne!(sig, good, "{name}");
        case(&format!("error-{name}"), "ERROR", why, TEXT, Some(sig));
    }
    for (name, text) in [
        ("trusted-covers", SCRIPT),
        ("tampered-covered-file", "echo other\n"),
    ] {
        files.insert(format!("cases/{name}/scripts/run.sh"), text.into());
    }

    // A repository in which everything is signed, for `heim audit`.
    files.insert("repository/SKILL.md".into(), TEXT.into());
    files.insert("repository/SKILL.md.sig".into(), good.into());

    let id = |k: &SigningKey| crypto::key_id(&k.verifying_key());
    let documents: Vec<Value> = revoked_digests
        .iter()
        .map(|d| json!({ "digest": format!("sha256:{d}"), "path": "/example/SKILL.md", "revoked_at": 1_700_000_000 }))
        .collect();
    let revocations = json!({
        "version": 1,
        "keys": [{ "key_id": id(&revoked), "revoked_at": 1_700_000_000 }],
        "documents": documents,
    });
    let public = |k: &SigningKey| crypto::encode_public_key(&k.verifying_key()).into_bytes();
    let snapshot = Snapshot {
        public_key: public(&own),
        revocations: Some(format!("{revocations:#}\n").into_bytes()),
        authority_files: BTreeMap::from([
            ("revoked.pub".to_owned(), public(&revoked)),
            ("team.pub".to_owned(), public(&team)),
        ]),
    };
    let manifest = snapshot.describe(7, &id(&own)).sign(&own);
    let bundle = "bundle/trust";
    files.insert(format!("{bundle}/manifest"), manifest.to_text().into());
    files.insert(format!("{bundle}/public.key"), snapshot.public_key);
    files.insert(
        format!("{bundle}/revocations.json"),
        snapshot.revocations.unwrap(),
    );
    for (name, bytes) in snapshot.authority_files {
        files.insert(format!("{bundle}/authorities/{name}"), bytes);
    }
    let index = json!({
        "now": NOW,
        "bundle": "bundle",
        "pin": id(&own),
        "sequence": 7,
        "seeds": { "own": crypto::hex(&[1; 32]), "team": crypto::hex(&[2; 32]),
                   "stranger": crypto::hex(&[3; 32]), "revoked": crypto::hex(&[4; 32]) },
        "cases": cases,
    });
    files.insert("vectors.json".into(), format!("{index:#}\n").into());
    files
}

#[test]
fn the_vectors_are_what_heim_writes() {
    let (root, files) = (folder(), vectors());
    if std::env::var_os("HEIM_WRITE_VECTORS").is_some() {
        for (name, bytes) in &files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
    }
    for (name, bytes) in &files {
        assert!(fs::read(root.join(name)).unwrap() == *bytes, "{name}");
    }
    let on_disk = walkdir::WalkDir::new(root)
        .into_iter()
        .filter(|e| e.as_ref().unwrap().file_type().is_file());
    assert_eq!(on_disk.count(), files.len(), "a file that is no vector");
}

#[test]
fn every_vector_has_its_state() {
    let root = folder();
    let index: Value =
        serde_json::from_slice(&fs::read(root.join("vectors.json")).unwrap()).unwrap();
    let (bundle, pin) = (root.join("bundle"), index["pin"].as_str().unwrap());
    let (authorities, revocations, info) = TrustStore::open_bundle(&bundle, pin, Some(7)).unwrap();
    assert_eq!(info.sequence, 7);
    assert!(TrustStore::open_bundle(&bundle, pin, Some(8)).is_err());
    let stranger = crypto::key_id(&key(3).verifying_key());
    assert!(TrustStore::open_bundle(&bundle, &stranger, None).is_err());

    let verifier = Verifier::new(authorities, revocations, NOW);
    let cases = index["cases"].as_array().unwrap();
    for case in cases {
        let document = case["document"].as_str().unwrap();
        let report = verifier.verify(&root.join(document));
        assert_eq!(
            report.state.as_str(),
            case["state"],
            "{document}: {}",
            report.detail
        );
    }
    // One for every state, as a program that only reads the exit code sees it.
    for (case, expected) in [
        ("trusted", 0),
        ("error-crlf", 1),
        ("unsigned", 10),
        ("tampered-document", 11),
        ("unknown-signer", 12),
        ("revoked-key", 13),
        ("expired", 14),
        ("scope-name", 15),
    ] {
        let document = root.join(format!("cases/{case}/SKILL.md"));
        let args = [
            "verify",
            document.to_str().unwrap(),
            "--bundle",
            bundle.to_str().unwrap(),
            "--pin",
            pin,
        ];
        assert_eq!(
            code(&heim(&Env::uninitialized(), &args)),
            expected,
            "{case}"
        );
    }
}

#[test]
fn any_change_to_a_manifest_is_refused() {
    let text = fs::read_to_string(folder().join("bundle/trust/manifest")).unwrap();
    assert_eq!(Manifest::parse(&text).unwrap().to_text(), text);
    let env = Env::uninitialized();
    let copy = env.work.join("bundle");
    for file in [
        "manifest",
        "public.key",
        "revocations.json",
        "authorities/team.pub",
    ] {
        for (name, bytes) in vectors() {
            if let Some(name) = name.strip_prefix("bundle/") {
                let path = copy.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
        }
        let pin = crypto::key_id(&key(1).verifying_key());
        assert!(TrustStore::open_bundle(&copy, &pin, None).is_ok());
        let path = copy.join("trust").join(file);
        let mut bytes = fs::read(&path).unwrap();
        bytes[20] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(
            TrustStore::open_bundle(&copy, &pin, None).is_err(),
            "{file}"
        );
    }
}

/// Every single bit of a signature and of its document counts.
#[test]
fn no_changed_bit_is_trusted() {
    let root = folder();
    let index: Value =
        serde_json::from_slice(&fs::read(root.join("vectors.json")).unwrap()).unwrap();
    let pin = index["pin"].as_str().unwrap();
    let (keys, revoked, _) = TrustStore::open_bundle(&root.join("bundle"), pin, None).unwrap();
    let verifier = Verifier::new(keys, revoked, NOW);
    let env = Env::uninitialized();
    let document = env.doc("SKILL.md", TEXT);
    let files = [
        (document.clone(), TEXT.as_bytes().to_vec()),
        (
            env.work.join("SKILL.md.sig"),
            fs::read(root.join("cases/trusted/SKILL.md.sig")).unwrap(),
        ),
    ];
    for (path, good) in &files {
        fs::write(path, good).unwrap();
    }
    assert!(verifier.verify(&document).state.is_trusted());
    for (path, good) in &files {
        for bit in 0..good.len() * 8 {
            let mut bytes = good.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            fs::write(path, bytes).unwrap();
            let state = verifier.verify(&document).state;
            assert!(!state.is_trusted(), "{} bit {bit}", path.display());
        }
        fs::write(path, good).unwrap();
    }
}
