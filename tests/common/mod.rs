#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use heimdall::keyfile::KdfParams;
use heimdall::signature::{ScopeKind, SigFile, SignPlan, sig_path};
use heimdall::trust_store::{Paths, TrustStore};
use heimdall::verifier::{Report, Verifier};

pub const T0: u64 = 1_800_000_000;
pub const PASS: &[u8] = b"correct horse battery staple";

/// An isolated HOME with an initialized authority. Never touches the real one.
pub struct Env {
    pub tmp: tempfile::TempDir,
    pub home: PathBuf,
    pub work: PathBuf,
    pub store: TrustStore,
}

impl Env {
    pub fn uninitialized() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        let paths = Paths::new(&home, None, None, None, None);
        Env {
            tmp,
            home,
            work,
            store: TrustStore::new(paths),
        }
    }

    pub fn new() -> Env {
        let env = Env::uninitialized();
        env.store.init(PASS, KdfParams::FAST_UNSAFE).unwrap();
        env
    }

    /// The unlocked authority key (test KDF cost).
    pub fn key(&self) -> ed25519_dalek::SigningKey {
        self.store.load_signing_key(PASS).unwrap()
    }

    /// Signs the store as it currently is, like `heim store seal`.
    pub fn reseal(&self) -> u64 {
        self.store.seal(&self.key()).unwrap()
    }

    pub fn doc(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.work.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    pub fn sign(&self, doc: &Path, kind: ScopeKind, days: Option<u64>) -> SigFile {
        let plan = SignPlan::new(doc, kind, days, T0).unwrap();
        let key = self.store.load_signing_key(PASS).unwrap();
        let sig = plan.sign(&key);
        plan.write(&sig).unwrap();
        sig
    }

    pub fn sign_default(&self, doc: &Path) -> SigFile {
        self.sign(doc, ScopeKind::Path, None)
    }

    pub fn verifier_at(&self, now: u64) -> Verifier {
        Verifier::from_store(&self.store, now).unwrap()
    }

    pub fn verify(&self, doc: &Path) -> Report {
        self.verifier_at(T0 + 1).verify(doc)
    }
}

pub fn read_sig(doc: &Path) -> String {
    fs::read_to_string(sig_path(doc)).unwrap()
}

/// Runs the program with the home of `env`. The environment is not emptied: heim
/// has to find `git`, and Windows its own folders.
pub fn heim(env: &Env, args: &[&str]) -> Output {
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
        .env_remove("APPDATA")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

/// The exit code.
pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

/// Everything it printed.
pub fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
