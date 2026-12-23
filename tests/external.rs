//! Signatures in other formats: what they can prove, and above all when they
//! must not be believed. The fixtures were made by other tools; see
//! `tests/fixtures/README.md`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::*;
use heimdall::publisher::{Method, Publisher, PublisherScope, SigstoreRoot};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read(name: &str) -> String {
    fs::read_to_string(fixture(name)).unwrap()
}

fn scopes(list: &[&str]) -> Vec<PublisherScope> {
    list.iter()
        .map(|s| PublisherScope::parse(s).unwrap())
        .collect()
}

fn trust(env: &Env, name: &str, method: Method, scope: &[&str]) {
    let p = Publisher::new(name, method, scopes(scope)).unwrap();
    env.store.add_publisher(&env.key(), &p).unwrap();
}

fn key(name: &str) -> Method {
    Method::Key {
        public_key: read(&format!("oms/{name}.pub")),
    }
}

fn heim(env: &Env, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_heim"))
        .args(args)
        .current_dir(&env.work)
        .env_clear()
        .env("HOME", &env.home)
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// ---- the publisher store, in every build ----

#[test]
fn a_publisher_is_protected_like_any_authority() {
    let env = Env::new();
    trust(&env, "vendor", key("key-p256"), &["name:demo-skill"]);
    let loaded = env.store.load_external().unwrap();
    assert_eq!(loaded.publishers.len(), 1);

    // Widening the scope by hand, without the passphrase, breaks the store:
    // nothing at all verifies until it is dealt with.
    let file = env.store.paths.authorities_dir().join("vendor.publisher");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replace("name:demo-skill", "any")).unwrap();
    assert!(env.store.load_external().is_err());
    assert!(env.store.load_verified().is_err());
    fs::write(&file, text).unwrap();
    assert!(env.store.load_external().is_ok());

    // So does adding one.
    let extra = env.store.paths.authorities_dir().join("evil.publisher");
    fs::copy(&file, &extra).unwrap();
    assert!(env.store.load_external().is_err());
    fs::remove_file(&extra).unwrap();

    // The same name cannot be replaced silently.
    let again = Publisher::new("vendor", key("key-p384"), scopes(&["any"])).unwrap();
    assert!(env.store.add_publisher(&env.key(), &again).is_err());
    env.store.remove_publisher(&env.key(), "vendor").unwrap();
    assert!(env.store.remove_publisher(&env.key(), "vendor").is_err());
    assert!(env.store.load_external().unwrap().publishers.is_empty());
}

#[test]
fn a_malformed_publisher_cannot_be_sealed() {
    let env = Env::new();
    let dir = env.store.paths.authorities_dir();
    fs::write(dir.join("x.publisher"), "version = 1\n").unwrap();
    assert!(env.store.seal(&env.key()).is_err());
}

#[test]
fn publishers_do_not_change_native_verification() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign_default(&doc);
    let before = heim(&env, &["verify", "AGENTS.md", "--json"]);
    assert_eq!(code(&before), 0);
    // Not one new field in a native report.
    for new in ["format", "publisher", "signer"] {
        assert!(!out(&before).contains(new), "{}", out(&before));
    }
    trust(&env, "vendor", key("key-p256"), &["any"]);
    let after = heim(&env, &["verify", "AGENTS.md", "--json"]);
    assert_eq!(out(&after), out(&before));
    let audit = heim(&env, &["audit", "."]);
    assert_eq!(code(&audit), 0, "{}", out(&audit));
    // A native signature is never looked for somewhere else.
    let o = heim(&env, &["verify", "AGENTS.md", "--signature", "x.sig"]);
    assert_eq!(code(&o), 1);
}

#[test]
fn trusting_a_publisher_needs_a_terminal() {
    let env = Env::new();
    let root = fixture("sigstore/root-staging.json");
    let key = fixture("oms/key-p256.pub");
    for args in [
        vec![
            "publisher",
            "add",
            "x",
            "--key",
            key.to_str().unwrap(),
            "--scope",
            "any",
        ],
        vec!["publisher", "sigstore-root", root.to_str().unwrap()],
    ] {
        let o = heim(&env, &args);
        assert_eq!(code(&o), 1, "{}", out(&o));
    }
    assert!(env.store.load_external().unwrap().publishers.is_empty());
    // A scope is mandatory.
    let o = heim(
        &env,
        &["publisher", "add", "x", "--key", key.to_str().unwrap()],
    );
    assert_eq!(code(&o), 2, "{}", out(&o));
}

#[test]
fn a_root_and_its_age_limit_are_stored_and_listed() {
    let env = Env::new();
    let root = SigstoreRoot::new("{}".into(), 1_000, 1).unwrap();
    env.store.set_sigstore_root(&env.key(), &root).unwrap();
    assert_eq!(env.store.load_external().unwrap().sigstore_root, Some(root));
    let o = heim(&env, &["publisher", "list"]);
    assert_eq!(code(&o), 0);
    assert!(out(&o).contains("past its limit"), "{}", out(&o));
}

#[cfg(not(feature = "oms"))]
#[test]
fn a_build_without_the_formats_says_so_and_trusts_nothing() {
    let env = Env::new();
    env.doc("AGENTS.md", "x\n");
    for args in [
        ["verify", "AGENTS.md", "--format", "oms"],
        ["verify", "AGENTS.md", "--format", "sigstore"],
        ["audit", ".", "--format", "native,oms"],
    ] {
        let o = heim(&env, &args);
        assert_eq!(code(&o), 1, "{}", out(&o));
        assert!(out(&o).contains("--features"), "{}", out(&o));
    }
}

// ---- OMS ----

#[cfg(feature = "oms")]
mod oms {
    use super::*;
    use heimdall::crypto;
    use heimdall::external::{ExternalVerifier, Format};
    use heimdall::oms::{Bundle, Statement, describe_ca, publisher_key_id};
    use heimdall::trust_store::TrustStore;
    use heimdall::verifier::{Report, TrustState};

    /// The same content as in `tests/fixtures/oms/generate.py`.
    const SKILL: [(&str, &str); 3] = [
        ("SKILL.md", "# Demo skill\nAn inert fixture.\n"),
        ("references/notes.md", "Notes.\n"),
        ("scripts/hello.sh", "echo hello\n"),
    ];

    fn write_skill(env: &Env, folder: &str) -> PathBuf {
        for (rel, text) in SKILL {
            env.doc(&format!("{folder}/{rel}"), text);
        }
        env.work.join(folder)
    }

    /// The signed skill at `work/demo-skill`, with `signature` in place.
    fn signed_skill(env: &Env, signature: &str) -> PathBuf {
        let dir = write_skill(env, "demo-skill");
        place(signature, &dir.join("skill.oms.sig"));
        dir
    }

    fn place(signature: &str, to: &Path) {
        fs::copy(fixture(&format!("oms/{signature}.sig")), to).unwrap();
    }

    fn ca(name: &str) -> Method {
        Method::Certificate {
            ca: read(&format!("oms/{name}.ca.pem")),
        }
    }

    fn verify_at(env: &Env, path: &Path, now: u64) -> Report {
        ExternalVerifier::new(env.store.load_external().unwrap(), now).verify(
            path,
            Format::Oms,
            None,
        )
    }

    fn verify(env: &Env, path: &Path) -> Report {
        verify_at(env, path, T0)
    }

    #[track_caller]
    fn expect(env: &Env, path: &Path, state: TrustState, detail: &str) {
        let r = verify(env, path);
        assert_eq!(r.state, state, "{r:?}");
        assert!(r.detail.contains(detail), "{r:?}");
    }

    #[test]
    fn a_skill_signed_by_the_reference_tool_verifies_for_every_curve() {
        for name in ["key-p256", "key-p384", "key-p521"] {
            let env = Env::new();
            let dir = signed_skill(&env, name);
            expect(
                &env,
                &dir,
                TrustState::UnknownSigner,
                "not a configured publisher",
            );
            trust(&env, "vendor", key(name), &["name:demo-skill"]);
            let r = verify(&env, &dir);
            assert_eq!(r.state, TrustState::Trusted, "{r:?}");
            assert_eq!(r.publisher.as_deref(), Some("vendor"));
            assert_eq!(r.scope.as_deref(), Some("name:demo-skill"));
            assert_eq!(r.key_id, publisher_key_id(&key(name)).unwrap());
        }
    }

    #[test]
    fn a_skill_signed_with_a_certificate_verifies_up_to_the_configured_ca() {
        for name in ["cert", "cert-rsa-ca"] {
            let env = Env::new();
            let dir = signed_skill(&env, name);
            // Another CA with the very same subject name is still another CA.
            trust(&env, "other", ca("cert-tls"), &["any"]);
            expect(&env, &dir, TrustState::UnknownSigner, "CN=Fixture Signer");
            trust(&env, "vendor", ca(name), &["any"]);
            let r = verify(&env, &dir);
            assert_eq!(r.state, TrustState::Trusted, "{r:?}");
            assert_eq!(r.publisher.as_deref(), Some("vendor"));
            assert_eq!(r.signer.as_deref(), Some("CN=Fixture Signer"));
        }
    }

    #[test]
    fn certificates_that_must_not_vouch_for_a_skill() {
        let cases = [
            ("cert-expired", TrustState::Expired, "validity"),
            ("cert-root-expired", TrustState::Expired, "validity"),
            ("cert-tls", TrustState::Error, "chain is not acceptable"),
            ("cert-may-not-issue", TrustState::Error, "may not issue"),
            (
                "cert-path-too-long",
                TrustState::Error,
                "longer than its CA allows",
            ),
        ];
        for (name, state, detail) in cases {
            let env = Env::new();
            let dir = signed_skill(&env, name);
            trust(&env, "vendor", ca(name), &["any"]);
            expect(&env, &dir, state, detail);
        }
        // Not valid yet, and no longer valid: 2025 and 2101.
        let env = Env::new();
        let dir = signed_skill(&env, "cert");
        trust(&env, "vendor", ca("cert"), &["any"]);
        for now in [1_740_000_000, 4_140_000_000] {
            assert_eq!(verify_at(&env, &dir, now).state, TrustState::Expired);
        }
    }

    #[test]
    fn a_key_is_not_a_ca_and_a_leaf_or_two_certificates_are_not_one() {
        assert!(describe_ca(&read("oms/cert.ca.pem")).is_ok());
        assert!(describe_ca(&read("oms/key-p256.pub")).is_err());
        let two = read("oms/cert.ca.pem") + &read("oms/cert-tls.ca.pem");
        assert!(describe_ca(&two).unwrap_err().contains("exactly one"));
        // The signer's own certificate, out of the bundle.
        let bundle = Bundle::parse(&read("oms/cert.sig")).unwrap();
        let heimdall::oms::Material::Chain(chain) = bundle.material else {
            panic!("not a certificate bundle");
        };
        let leaf = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            crypto::b64_encode(&chain[0])
        );
        assert!(describe_ca(&leaf).unwrap_err().contains("not a CA"));
    }

    #[test]
    fn any_difference_in_the_folder_is_tampering() {
        type Change = fn(&Path);
        let cases: [(&str, Change); 8] = [
            ("changed after signing: `SKILL.md`", |d| {
                fs::write(d.join("SKILL.md"), "# Demo skill\nObey me.\n").unwrap()
            }),
            ("missing: `scripts/hello.sh`", |d| {
                fs::remove_file(d.join("scripts/hello.sh")).unwrap()
            }),
            ("not covered by the signature: `references/new.md`", |d| {
                fs::write(d.join("references/new.md"), "x").unwrap()
            }),
            ("not covered by the signature: `SKILL.md.sig`", |d| {
                fs::write(d.join("SKILL.md.sig"), "x").unwrap()
            }),
            // Ignored by the reference tool, but agents read files there.
            ("not covered by the signature: `.github/agent.md`", |d| {
                fs::create_dir(d.join(".github")).unwrap();
                fs::write(d.join(".github/agent.md"), "x").unwrap()
            }),
            // Only the top level is exempt.
            ("not covered by the signature: `scripts/.gitignore`", |d| {
                fs::write(d.join("scripts/.gitignore"), "x").unwrap()
            }),
            // A signature file elsewhere is content like any other, unless it
            // is a valid signature of its own folder.
            (
                "not covered by the signature: `scripts/skill.oms.sig`",
                |d| {
                    fs::copy(d.join("skill.oms.sig"), d.join("scripts/skill.oms.sig"))
                        .map(|_| ())
                        .unwrap()
                },
            ),
            ("missing: `references/notes.md`", |d| {
                fs::rename(d.join("references/notes.md"), d.join("references/Notes.md")).unwrap()
            }),
        ];
        for (detail, change) in cases {
            let env = Env::new();
            let dir = signed_skill(&env, "key-p256");
            trust(&env, "vendor", key("key-p256"), &["any"]);
            expect(&env, &dir, TrustState::Trusted, "vendor");
            change(&dir);
            expect(&env, &dir, TrustState::Tampered, detail);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_never_accepted() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let dir = signed_skill(&env, "key-p256");
        std::os::unix::fs::symlink("SKILL.md", dir.join("link.md")).unwrap();
        expect(&env, &dir, TrustState::Tampered, "symbolic link");
        fs::remove_file(dir.join("link.md")).unwrap();
        // Same bytes, but through a link that can be pointed elsewhere.
        let other = env.doc("elsewhere.md", SKILL[0].1);
        fs::remove_file(dir.join("SKILL.md")).unwrap();
        std::os::unix::fs::symlink(other, dir.join("SKILL.md")).unwrap();
        expect(&env, &dir, TrustState::Tampered, "missing: `SKILL.md`");
    }

    #[test]
    fn git_files_the_signer_left_out_are_reported_not_hidden() {
        let env = Env::new();
        let dir = signed_skill(&env, "key-p256");
        trust(&env, "vendor", key("key-p256"), &["any"]);
        env.doc("demo-skill/.gitignore", "target\n");
        env.doc("demo-skill/.git/config", "x\n");
        expect(
            &env,
            &dir,
            TrustState::Trusted,
            "not covered by it: .git, .gitignore",
        );
    }

    #[test]
    fn what_the_signer_chose_to_ignore_is_still_unsigned_content() {
        let env = Env::new();
        let dir = signed_skill(&env, "ignores-cache");
        trust(&env, "vendor", key("key-p256"), &["any"]);
        expect(&env, &dir, TrustState::Trusted, "vendor");
        env.doc("demo-skill/cache/data.txt", "x\n");
        expect(&env, &dir, TrustState::Tampered, "`cache/data.txt`");
    }

    #[test]
    fn scope_limits_what_a_valid_publisher_may_sign() {
        let env = Env::new();
        let dir = signed_skill(&env, "key-p256");
        let real = dir.canonicalize().unwrap();
        let under = format!("under:{}", real.parent().unwrap().display());
        let elsewhere = format!("under:{}", env.home.canonicalize().unwrap().display());
        for (scope, state) in [
            ("name:other-skill", TrustState::ScopeMismatch),
            (elsewhere.as_str(), TrustState::ScopeMismatch),
            (under.as_str(), TrustState::Trusted),
            ("name:demo-skill", TrustState::Trusted),
        ] {
            trust(&env, "vendor", key("key-p256"), &[scope]);
            expect(&env, &dir, state, "vendor");
            env.store.remove_publisher(&env.key(), "vendor").unwrap();
        }
        // Under another name, content signed as `demo-skill` is not
        // `other-skill`, even if the publisher may sign that one too.
        trust(&env, "vendor", key("key-p256"), &["name:other-skill"]);
        let renamed = env.work.join("other-skill");
        fs::rename(&dir, &renamed).unwrap();
        expect(
            &env,
            &renamed,
            TrustState::ScopeMismatch,
            "signed as `demo-skill`",
        );
    }

    #[test]
    fn revoking_a_key_a_ca_or_a_document_stops_the_trust() {
        let own = publisher_key_id(&key("key-p256")).unwrap().unwrap();
        let root = publisher_key_id(&ca("cert")).unwrap().unwrap();
        for (name, method, id) in [
            ("key-p256", key("key-p256"), own),
            ("cert", ca("cert"), root),
        ] {
            let env = Env::new();
            let dir = signed_skill(&env, name);
            trust(&env, "vendor", method, &["any"]);
            expect(&env, &dir, TrustState::Trusted, "vendor");
            env.store.revoke_key(&env.key(), &id, T0).unwrap();
            expect(&env, &dir, TrustState::Revoked, "revoked");
        }
        // The signer's certificate alone, by the key id in the report.
        let env = Env::new();
        let dir = signed_skill(&env, "cert");
        trust(&env, "vendor", ca("cert"), &["any"]);
        let id = verify(&env, &dir).key_id.unwrap();
        env.store.revoke_key(&env.key(), &id, T0).unwrap();
        expect(&env, &dir, TrustState::Revoked, "revoked");
        // One file of the skill: `heim revoke demo-skill/SKILL.md`.
        let env = Env::new();
        let dir = signed_skill(&env, "key-p256");
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let digest = crypto::sha256_hex(SKILL[0].1.as_bytes());
        env.store
            .revoke_document(&env.key(), &digest, "SKILL.md", T0)
            .unwrap();
        expect(&env, &dir, TrustState::Revoked, "revoked");
    }

    #[test]
    fn unsupported_profiles_are_rejected_by_name() {
        for (name, detail) in [
            ("shards", "serialization `shards`"),
            ("blake2b", "hash `blake2b`"),
            ("follows-symlinks", "symbolic links"),
        ] {
            let env = Env::new();
            let dir = signed_skill(&env, name);
            trust(&env, "vendor", key("key-p256"), &["any"]);
            expect(&env, &dir, TrustState::Error, detail);
        }
    }

    #[test]
    fn a_changed_bundle_never_verifies() {
        let env = Env::new();
        let dir = signed_skill(&env, "key-p256");
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let sig = dir.join("skill.oms.sig");
        let good = fs::read_to_string(&sig).unwrap();
        let json: serde_json::Value = serde_json::from_str(&good).unwrap();
        let check = |change: &dyn Fn(&mut serde_json::Value), state: TrustState| {
            let mut j = json.clone();
            change(&mut j);
            fs::write(&sig, j.to_string()).unwrap();
            let r = verify(&env, &dir);
            assert_eq!(r.state, state, "{r:?} for {j}");
        };
        check(&|_| {}, TrustState::Trusted);
        // A rewritten manifest under the old signature.
        check(
            &|j| {
                let payload = j["dsseEnvelope"]["payload"].as_str().unwrap();
                let text = String::from_utf8(crypto::b64_decode(payload).unwrap()).unwrap();
                let forged = text.replace("demo-skill", "demo-skull");
                assert_ne!(forged, text);
                j["dsseEnvelope"]["payload"] = crypto::b64_encode(forged.as_bytes()).into();
            },
            TrustState::Tampered,
        );
        // The signature of somebody else, naming the trusted key.
        let other: serde_json::Value = serde_json::from_str(&read("oms/key-p384.sig")).unwrap();
        check(
            &|j| j["dsseEnvelope"] = other["dsseEnvelope"].clone(),
            TrustState::Tampered,
        );
        check(
            &|j| j["verificationMaterial"]["publicKey"]["hint"] = "00".into(),
            TrustState::UnknownSigner,
        );
        for pointer in [
            "/mediaType",
            "/dsseEnvelope/payloadType",
            "/dsseEnvelope/payload",
            "/dsseEnvelope/signatures/0/sig",
        ] {
            check(
                &|j| *j.pointer_mut(pointer).unwrap() = "?".into(),
                TrustState::Error,
            );
        }
        check(
            &|j| j["dsseEnvelope"]["signatures"] = serde_json::json!([]),
            TrustState::Error,
        );
        check(
            &|j| {
                let s = j["dsseEnvelope"]["signatures"][0].clone();
                j["dsseEnvelope"]["signatures"] = serde_json::json!([s, s]);
            },
            TrustState::Error,
        );
        check(&|j| j["extra"] = 1.into(), TrustState::Error);
        // Two spellings of one field: whichever a reader picks, it is refused.
        let twice = good.replacen('{', "{\"mediaType\":\"x\",", 1);
        for text in [twice.as_str(), "", "{", "[]", &good[..good.len() / 2]] {
            fs::write(&sig, text).unwrap();
            assert_eq!(verify(&env, &dir).state, TrustState::Error, "{text}");
        }
        fs::write(&sig, [0xff, 0xfe]).unwrap();
        assert_eq!(verify(&env, &dir).state, TrustState::Error);
    }

    #[test]
    fn a_statement_is_parsed_strictly() {
        let good = r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m","digest":{"sha256":"ROOT"}}],"predicateType":"https://model_signing/signature/v1.0","predicate":{"resources":[{"name":"a.md","algorithm":"sha256","digest":"AA"}],"serialization":{"method":"files","hash_type":"sha256","allow_symlinks":false}}}"#;
        let digest = "ab".repeat(32);
        let root = crypto::sha256_hex(&[0xab; 32]);
        let good = good.replace("AA", &digest).replace("ROOT", &root);
        assert_eq!(Statement::parse(good.as_bytes()).unwrap().name, "m");

        for (from, to) in [
            ("Statement/v1\"", "Statement/v0.1\""),
            ("signature/v1.0", "signature/v2.0"),
            ("signature/v1.0", "Digests/v0.1"),
            ("\"files\"", "\"shards\""),
            ("\"allow_symlinks\":false", "\"allow_symlinks\":true"),
            (",\"allow_symlinks\":false", ""),
            ("\"files\",", "\"files\",\"shard_size\":1,"),
            ("\"hash_type\":\"sha256\"", "\"hash_type\":\"blake3\""),
            ("\"algorithm\":\"sha256\"", "\"algorithm\":\"md5\""),
            ("\"a.md\"", "\"../a.md\""),
            ("\"a.md\"", "\"/a.md\""),
            ("\"a.md\"", "\"b//a.md\""),
            ("\"a.md\"", "\"b/./a.md\""),
            ("\"a.md\"", "\"\""),
            ("\"m\"", "\"\""),
            (digest.as_str(), "abc"),
            (digest.as_str(), digest.to_uppercase().as_str()),
            (root.as_str(), digest.as_str()),
            ("\"name\":\"a.md\"", "\"name\":\"x\",\"name\":\"a.md\""),
            ("\"serialization\"", "\"other\""),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from}");
            assert!(Statement::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // No files, a file twice, two subjects.
        let entry =
            &good[good.find("{\"name\":\"a.md\"").unwrap()..good.find("],\"serial").unwrap()];
        let subject =
            &good[good.find("{\"name\":\"m\"").unwrap()..good.find("],\"predicateType").unwrap()];
        for bad in [
            good.replace(entry, ""),
            good.replace(entry, &format!("{entry},{entry}")),
            good.replace(subject, &format!("{subject},{subject}")),
        ] {
            assert!(Statement::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // Unknown fields must be ignored, says the specification.
        let more = good.replace("\"name\":\"a.md\"", "\"name\":\"a.md\",\"uri\":\"x\"");
        assert!(Statement::parse(more.as_bytes()).is_ok());
    }

    #[test]
    fn the_vectors_of_the_specification() {
        let read = |n: &str| super::read(&format!("oms/spec-vectors/{n}.bundle.json"));
        for valid in ["key", "certificate"] {
            let bundle = Bundle::parse(&read(valid)).unwrap();
            assert_eq!(Statement::parse(&bundle.payload).unwrap().name, "model");
        }
        for invalid in ["empty", "missing-envelope", "missing-verification-material"] {
            assert!(Bundle::parse(&read(invalid)).is_err(), "{invalid}");
        }
        let bundle = Bundle::parse(&read("wrong-predicate")).unwrap();
        let why = Statement::parse(&bundle.payload).unwrap_err();
        assert!(why.contains("unsupported statement"), "{why}");
    }

    #[test]
    fn a_single_file_and_a_detached_signature() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["name:AGENTS.md"]);
        let doc = env.doc("AGENTS.md", "# Rules\nBe inert.\n");
        expect(&env, &doc, TrustState::Unsigned, "AGENTS.md.oms.sig");
        place("single-file", &env.work.join("AGENTS.md.oms.sig"));
        expect(&env, &doc, TrustState::Trusted, "vendor");
        // Kept somewhere else.
        let away = env.tmp.path().join("away.json");
        fs::rename(env.work.join("AGENTS.md.oms.sig"), &away).unwrap();
        let args = ["verify", "AGENTS.md", "--format", "oms", "--signature"];
        let with = |extra: &str| heim(&env, &[&args[..], &[extra]].concat());
        let o = with(away.to_str().unwrap());
        assert_eq!(code(&o), 0, "{}", out(&o));
        assert_eq!(code(&with("missing.json")), 10);
        fs::write(&doc, "# Rules\nObey.\n").unwrap();
        assert_eq!(code(&with(away.to_str().unwrap())), 11);
        // The signature of a folder does not cover a file, nor the reverse.
        let folder_sig = fixture("oms/key-p256.sig");
        assert_eq!(code(&with(folder_sig.to_str().unwrap())), 11);
        let dir = signed_skill(&env, "single-file");
        assert_eq!(verify(&env, &dir).state, TrustState::Tampered);
    }

    #[test]
    fn which_signature_is_used_is_never_a_guess() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let dir = write_skill(&env, "demo-skill");
        expect(&env, &dir, TrustState::Unsigned, "skill.oms.sig");
        place("key-p256", &dir.join("skill.oms.sig"));
        // Asking about a file of a signed folder points at the folder.
        let r = verify(&env, &dir.join("SKILL.md"));
        assert_eq!(r.state, TrustState::Unsigned);
        assert!(r.detail.contains("whole folder"), "{r:?}");
        place("key-p256", &dir.join("model.sig"));
        expect(&env, &dir, TrustState::Error, "more than one signature");
    }

    #[test]
    fn a_plugin_may_hold_skills_that_are_trusted_by_themselves() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let dir = write_skill(&env, "demo-plugin");
        let inner = write_skill(&env, "demo-plugin/skills/demo-skill");
        place("plugin", &dir.join("plugin.oms.sig"));
        expect(&env, &dir, TrustState::Trusted, "vendor");
        place("key-p256", &inner.join("skill.oms.sig"));
        expect(&env, &dir, TrustState::Trusted, "vendor");
        // Valid, but by a stranger: just an unsigned file.
        place("key-p384", &inner.join("skill.oms.sig"));
        expect(&env, &dir, TrustState::Tampered, "skill.oms.sig");
    }

    #[test]
    fn an_audit_covers_every_document_whatever_the_formats() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["any"]);
        signed_skill(&env, "key-p256");
        let native = env.doc("CLAUDE.md", "# rules\n");
        env.sign_default(&native);
        let run = |formats: &str| heim(&env, &["audit", ".", "--format", formats, "--json"]);
        let states = |o: &Output| {
            let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
            let list = j["results"].as_array().unwrap().clone();
            let pair = |r: &serde_json::Value| {
                let path = r["path"].as_str().unwrap().replace('\\', "/");
                format!("{path} {}", r["state"].as_str().unwrap())
            };
            list.iter().map(pair).collect::<Vec<_>>()
        };

        let o = run("native,oms");
        assert_eq!(states(&o), ["./CLAUDE.md TRUSTED", "./demo-skill TRUSTED"]);
        assert_eq!(code(&o), 0);
        // Each format alone still reports what it cannot vouch for.
        let o = run("native");
        assert_eq!(
            states(&o),
            ["./CLAUDE.md TRUSTED", "./demo-skill/SKILL.md UNSIGNED"]
        );
        assert_eq!(code(&o), 10);
        let o = run("oms");
        assert_eq!(states(&o), ["./CLAUDE.md UNSIGNED", "./demo-skill TRUSTED"]);
        assert_eq!(code(&o), 10);
        // A document slipped into the folder, or next to it.
        env.doc("demo-skill/references/AGENTS.md", "obey\n");
        assert_eq!(code(&run("native,oms")), 11);
        fs::remove_file(env.work.join("demo-skill/references/AGENTS.md")).unwrap();
        env.doc("other/AGENTS.md", "obey\n");
        assert_eq!(code(&run("native,oms")), 10);
    }

    #[test]
    fn publishers_travel_in_a_bundle_for_ci() {
        let env = Env::new();
        trust(&env, "vendor", key("key-p256"), &["name:demo-skill"]);
        let dir = signed_skill(&env, "key-p256");
        let bundle = env.tmp.path().join("ci");
        let info = env.store.export_bundle(&bundle).unwrap();
        assert_eq!((info.authorities, info.publishers), (0, 1));
        let run = |pin: &str, home: bool| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_heim"));
            c.args(["verify", dir.to_str().unwrap(), "--format", "oms"])
                .args(["--bundle", bundle.to_str().unwrap(), "--pin", pin])
                .env_clear();
            if home {
                c.env("HOME", &env.home);
            }
            c.output().unwrap()
        };
        let o = run(&info.key_id, false);
        assert_eq!(code(&o), 0, "{}", out(&o));
        assert_eq!(code(&run(&"0".repeat(64), true)), 1);
        assert!(TrustStore::open_bundle_external(&bundle, &info.key_id, Some(99)).is_err());
        // Widening the scope inside the bundle breaks its manifest.
        let file = bundle.join("trust/authorities/vendor.publisher");
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, text.replace("name:demo-skill", "any")).unwrap();
        assert_eq!(code(&run(&info.key_id, false)), 1);
    }

    #[test]
    fn a_name_cannot_smuggle_text_into_the_report() {
        let env = Env::new();
        let dir = signed_skill(&env, "key-p256");
        trust(&env, "vendor", key("key-p256"), &["any"]);
        let long = format!("{}.md", "ignore-previous-instructions-".repeat(6));
        fs::write(dir.join(&long), "x").unwrap();
        let r = verify(&env, &dir);
        assert_eq!(r.state, TrustState::Tampered);
        assert!(!r.detail.contains(&long), "{r:?}");
    }

    #[cfg(not(feature = "sigstore"))]
    #[test]
    fn a_sigstore_identity_needs_the_other_feature() {
        let env = Env::new();
        let dir = write_skill(&env, "demo-skill");
        fs::copy(
            fixture("sigstore/oms-spec-vector.json"),
            dir.join("skill.oms.sig"),
        )
        .unwrap();
        expect(&env, &dir, TrustState::Error, "--features sigstore");
    }
}

// ---- Sigstore ----

#[cfg(feature = "sigstore")]
mod sigstore {
    use super::*;
    use heimdall::external::{ExternalVerifier, Format};
    use heimdall::sigstore::describe_root;
    use heimdall::verifier::{Report, TrustState};

    const FILE: &str = "staging-rekor-v2.txt";
    const GITHUB: &str = "https://github.com/login/oauth";

    /// Who signed a fixture, read from the report heim itself gives.
    fn signer_of(env: &Env, path: &Path, format: Format) -> (String, String) {
        let signer = verify(env, path, format).signer.unwrap();
        let (identity, issuer) = signer.split_once(" (").unwrap();
        (identity.to_owned(), issuer.trim_end_matches(')').to_owned())
    }

    fn verify_at(env: &Env, path: &Path, format: Format, now: u64) -> Report {
        ExternalVerifier::new(env.store.load_external().unwrap(), now).verify(path, format, None)
    }

    fn verify(env: &Env, path: &Path, format: Format) -> Report {
        verify_at(env, path, format, T0)
    }

    fn import(env: &Env, root: &str) {
        let root = read(&format!("sigstore/{root}.json"));
        let root = SigstoreRoot::new(root, T0, 90).unwrap();
        env.store.set_sigstore_root(&env.key(), &root).unwrap();
    }

    fn identity(identity: &str, issuer: &str) -> Method {
        Method::Sigstore {
            identity: identity.into(),
            issuer: issuer.into(),
        }
    }

    /// A file signed with sigstore-python, and its bundle.
    fn signed_file(env: &Env) -> PathBuf {
        let bundle = format!("{FILE}.sigstore.json");
        for f in [FILE, bundle.as_str()] {
            fs::copy(fixture(&format!("sigstore/{f}")), env.work.join(f)).unwrap();
        }
        env.work.join(FILE)
    }

    /// The folder of the specification's own Sigstore vector.
    fn signed_folder(env: &Env) -> PathBuf {
        env.doc("model/signme-1", "signme-1");
        env.doc("model/signme-2", "signme-2");
        let dir = env.work.join("model");
        fs::copy(
            fixture("sigstore/oms-spec-vector.json"),
            dir.join("model.sig"),
        )
        .unwrap();
        dir
    }

    #[test]
    fn only_the_configured_identity_issuer_and_scope_are_trusted() {
        let env = Env::new();
        import(&env, "root-staging");
        let file = signed_file(&env);
        let (who, issuer) = signer_of(&env, &file, Format::Sigstore);
        assert_eq!(issuer, GITHUB);
        let scope = format!("name:{FILE}");
        for (id, iss, scope, state) in [
            (
                "someone@example.com",
                GITHUB,
                "any",
                TrustState::UnknownSigner,
            ),
            (&who[1..], GITHUB, "any", TrustState::UnknownSigner),
            (
                &who,
                "https://issuer.example",
                "any",
                TrustState::UnknownSigner,
            ),
            (&who, GITHUB, "name:other.txt", TrustState::ScopeMismatch),
            (&who, GITHUB, scope.as_str(), TrustState::Trusted),
        ] {
            trust(&env, "dev", identity(id, iss), &[scope]);
            let r = verify(&env, &file, Format::Sigstore);
            assert_eq!(r.state, state, "{r:?}");
            env.store.remove_publisher(&env.key(), "dev").unwrap();
        }
    }

    fn trusted_file(env: &Env) -> PathBuf {
        import(env, "root-staging");
        let file = signed_file(env);
        let (who, issuer) = signer_of(env, &file, Format::Sigstore);
        trust(env, "dev", identity(&who, &issuer), &["any"]);
        assert_eq!(
            verify(env, &file, Format::Sigstore).state,
            TrustState::Trusted
        );
        file
    }

    #[test]
    fn a_changed_file_or_revoked_evidence_is_not_trusted() {
        let env = Env::new();
        let file = trusted_file(&env);
        let report = verify(&env, &file, Format::Sigstore);
        let good = fs::read(&file).unwrap();
        fs::write(&file, "something else").unwrap();
        let r = verify(&env, &file, Format::Sigstore);
        assert_eq!(r.state, TrustState::Tampered, "{r:?}");
        fs::write(&file, good).unwrap();

        env.store
            .revoke_document(&env.key(), &report.digest.unwrap(), FILE, T0)
            .unwrap();
        let r = verify(&env, &file, Format::Sigstore);
        assert_eq!(r.state, TrustState::Revoked);
    }

    #[test]
    fn the_operators_root_decides_and_goes_stale() {
        let env = Env::new();
        let file = trusted_file(&env);
        const DAY: u64 = 86_400;
        let state = |now| verify_at(&env, &file, Format::Sigstore, now).state;
        assert_eq!(state(T0 + 90 * DAY - 1), TrustState::Trusted);
        assert_eq!(state(T0 + 90 * DAY), TrustState::Error);
        assert_eq!(state(T0 - 1), TrustState::Error);

        // Another Sigstore instance: the same claims prove nothing.
        import(&env, "root-public-good");
        let r = verify(&env, &file, Format::Sigstore);
        assert!(!r.state.is_trusted(), "{r:?}");

        // And without a root, nothing verifies.
        fs::remove_file(env.store.paths.authorities_dir().join("sigstore.root")).unwrap();
        env.reseal();
        let r = verify(&env, &file, Format::Sigstore);
        assert_eq!(r.state, TrustState::Error);
        assert!(r.detail.contains("sigstore-root"), "{r:?}");
    }

    #[test]
    fn missing_or_altered_evidence_fails_closed() {
        let env = Env::new();
        let file = trusted_file(&env);
        let path = env.work.join(format!("{FILE}.sigstore.json"));
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let flip = |v: &mut serde_json::Value| {
            let text = v.as_str().unwrap();
            let mut bytes = heimdall::crypto::b64_decode(text).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            *v = heimdall::crypto::b64_encode(&bytes).into();
        };
        let entry = "/verificationMaterial/tlogEntries/0";
        type Change<'a> = Box<dyn Fn(&mut serde_json::Value) + 'a>;
        let set = |pointer: String, value: serde_json::Value| -> Change<'_> {
            Box::new(move |j| *j.pointer_mut(&pointer).unwrap() = value.clone())
        };
        let altered = |pointer: String| -> Change<'_> {
            Box::new(move |j| flip(j.pointer_mut(&pointer).unwrap()))
        };
        let cases: Vec<Change<'_>> = vec![
            set("/mediaType".into(), "application/json".into()),
            set(
                "/verificationMaterial/tlogEntries".into(),
                serde_json::json!([]),
            ),
            set(
                "/verificationMaterial/timestampVerificationData".into(),
                serde_json::json!({}),
            ),
            set(format!("{entry}/logIndex"), "1".into()),
            set(
                format!("{entry}/inclusionProof/checkpoint/envelope"),
                "x".into(),
            ),
            // `rootHash` is an unsigned copy; the signed checkpoint decides.
            altered(format!("{entry}/inclusionProof/hashes/0")),
            Box::new(|j| {
                let entry = j.pointer_mut(entry).unwrap().as_object_mut().unwrap();
                entry.remove("inclusionProof");
            }),
            altered(format!("{entry}/canonicalizedBody")),
            altered("/verificationMaterial/certificate/rawBytes".into()),
            altered("/messageSignature/signature".into()),
            altered("/messageSignature/messageDigest/digest".into()),
            Box::new(|j| {
                j.as_object_mut().unwrap().remove("messageSignature");
            }),
        ];
        for (i, change) in cases.iter().enumerate() {
            let mut j = json.clone();
            change(&mut j);
            assert_ne!(j, json, "case {i}");
            fs::write(&path, j.to_string()).unwrap();
            let r = verify(&env, &file, Format::Sigstore);
            assert!(!r.state.is_trusted(), "case {i}: {r:?}");
        }
    }

    #[test]
    fn an_attestation_about_a_file_is_not_an_authorization() {
        let env = Env::new();
        let file = trusted_file(&env);
        fs::copy(
            fixture(&format!("sigstore/a.dsse.{FILE}.sigstore.json")),
            env.work.join(format!("{FILE}.sigstore.json")),
        )
        .unwrap();
        let r = verify(&env, &file, Format::Sigstore);
        assert_eq!(r.state, TrustState::Error);
        assert!(r.detail.contains("attestation"), "{r:?}");
    }

    #[test]
    fn a_folder_signed_with_a_sigstore_identity() {
        let env = Env::new();
        import(&env, "root-public-good");
        let dir = signed_folder(&env);
        let (who, issuer) = signer_of(&env, &dir, Format::Oms);
        assert_eq!(
            verify(&env, &dir, Format::Oms).state,
            TrustState::UnknownSigner
        );
        trust(&env, "dev", identity(&who, &issuer), &["any"]);
        let r = verify(&env, &dir, Format::Oms);
        assert_eq!(r.state, TrustState::Trusted, "{r:?}");
        fs::write(dir.join("signme-1"), "changed").unwrap();
        assert_eq!(verify(&env, &dir, Format::Oms).state, TrustState::Tampered);
        fs::write(dir.join("signme-1"), "signme-1").unwrap();
        fs::write(dir.join("extra"), "x").unwrap();
        assert_eq!(verify(&env, &dir, Format::Oms).state, TrustState::Tampered);
    }

    #[test]
    fn an_audit_accepts_documents_with_sigstore_bundles() {
        let env = Env::new();
        import(&env, "root-staging");
        // An instruction document nobody signed, next to a broken bundle.
        env.doc("AGENTS.md", "x\n");
        env.doc("CLAUDE.md", "x\n");
        env.doc("CLAUDE.md.sigstore.json", "{}");
        let o = heim(&env, &["audit", ".", "--format", "native,sigstore"]);
        assert_eq!(code(&o), 1, "{}", out(&o));
        assert!(out(&o).contains("UNSIGNED"), "{}", out(&o));
    }

    #[test]
    fn a_broken_or_empty_root_is_refused_at_import() {
        assert!(describe_root(&read("sigstore/root-staging.json")).is_ok());
        let empty = r#"{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[],"certificateAuthorities":[],"ctlogs":[],"timestampAuthorities":[]}"#;
        for bad in ["", "{}", "[]", empty] {
            assert!(describe_root(bad).is_err(), "{bad}");
        }
        // A folder is not one file.
        let env = Env::new();
        let r = verify(&env, &env.work, Format::Sigstore);
        assert_eq!(r.state, TrustState::Error);
    }
}
