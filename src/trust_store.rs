//! Local trust store: keys, authorities, revocations, configuration.
//!
//! Layout (RFC §11). The private key lives apart from the public configuration:
//!
//! ```text
//! $XDG_CONFIG_HOME/heimdall/   (default ~/.config/heimdall)
//!   config.toml  trust/{public.key,authorities/,revocations.json}
//!   policies/global.md  adapters/*.toml  audit/
//! $XDG_DATA_HOME/heimdall/private.key   (default ~/.local/share/heimdall, mode 0600)
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::anchor::AnchorSource;
use crate::config::Config;
use crate::crypto;
use crate::error::{Error, Result};
use crate::keyfile::{self, Format, KdfParams};
use crate::manifest::{self, Manifest, Snapshot};
use crate::platform;
use crate::publisher::{self, External, Publisher, SigstoreRoot};

/// Every filesystem location Heimdall reads or writes. Built explicitly so that
/// tests never depend on (or touch) the real environment.
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    /// `$XDG_CONFIG_HOME` (default `~/.config`): parent of `heimdall/` and of
    /// other tools' configuration such as `opencode/`.
    pub config_home: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub claude_dir: PathBuf,
    pub codex_dir: PathBuf,
    /// `%APPDATA%` on Windows (where Goose keeps its configuration); `None` elsewhere.
    pub app_data: Option<PathBuf>,
    /// The root-owned anchor to hold the store against. Set from the system by
    /// [`Paths::from_env`]; `None` for explicit paths and bundles.
    pub anchor: Option<AnchorSource>,
}

fn absolute_env(value: Option<String>) -> Option<PathBuf> {
    value
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

impl Paths {
    pub fn new(
        home: &Path,
        xdg_config: Option<String>,
        xdg_data: Option<String>,
        claude_config_dir: Option<String>,
        codex_home: Option<String>,
    ) -> Paths {
        let config = absolute_env(xdg_config).unwrap_or_else(|| home.join(".config"));
        let data = absolute_env(xdg_data).unwrap_or_else(|| home.join(".local/share"));
        Paths {
            home: home.to_owned(),
            config_dir: config.join("heimdall"),
            config_home: config.clone(),
            data_dir: data.join("heimdall"),
            claude_dir: absolute_env(claude_config_dir).unwrap_or_else(|| home.join(".claude")),
            codex_dir: absolute_env(codex_home).unwrap_or_else(|| home.join(".codex")),
            app_data: None,
            anchor: None,
        }
    }

    pub fn from_env() -> Result<Paths> {
        // HOME first (also set by Git Bash and by the tests), then the Windows
        // profile folder; either must be an absolute path.
        let home = absolute_env(std::env::var("HOME").ok())
            .or_else(|| absolute_env(std::env::var("USERPROFILE").ok()))
            .ok_or_else(|| {
                Error::Config(
                    "HOME (or USERPROFILE on Windows) is not set to an absolute path".into(),
                )
            })?;
        let mut paths = Paths::new(
            &home,
            std::env::var("XDG_CONFIG_HOME").ok(),
            std::env::var("XDG_DATA_HOME").ok(),
            std::env::var("CLAUDE_CONFIG_DIR").ok(),
            std::env::var("CODEX_HOME").ok(),
        );
        if cfg!(windows) {
            paths.app_data = absolute_env(std::env::var("APPDATA").ok());
        }
        paths.anchor = Some(AnchorSource::system()?);
        Ok(paths)
    }

    /// A view of an exported trust bundle: only `<dir>/trust/` is ever read.
    /// The other locations point inside `dir` and are never used.
    pub fn for_bundle(dir: &Path) -> Paths {
        Paths {
            home: dir.to_owned(),
            config_home: dir.to_owned(),
            config_dir: dir.to_owned(),
            data_dir: dir.join("unused"),
            claude_dir: dir.join("unused"),
            codex_dir: dir.join("unused"),
            app_data: None,
            anchor: None,
        }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn trust_dir(&self) -> PathBuf {
        self.config_dir.join("trust")
    }
    pub fn public_key(&self) -> PathBuf {
        self.trust_dir().join("public.key")
    }
    pub fn authorities_dir(&self) -> PathBuf {
        self.trust_dir().join("authorities")
    }
    /// Signed manifest of `public.key`, `authorities/` and `revocations.json`.
    pub fn manifest(&self) -> PathBuf {
        self.trust_dir().join("manifest")
    }

    pub fn revocations(&self) -> PathBuf {
        self.trust_dir().join("revocations.json")
    }
    pub fn policies_dir(&self) -> PathBuf {
        self.config_dir.join("policies")
    }
    pub fn global_policy(&self) -> PathBuf {
        self.policies_dir().join("global.md")
    }
    pub fn adapters_dir(&self) -> PathBuf {
        self.config_dir.join("adapters")
    }
    pub fn audit_dir(&self) -> PathBuf {
        self.config_dir.join("audit")
    }
    /// What `heim add` installed, and from where.
    pub fn lock_file(&self) -> PathBuf {
        self.config_dir.join("heim.lock")
    }
    /// The signed list of what the agents of this machine load.
    pub fn approved(&self) -> PathBuf {
        self.config_dir.join("approved")
    }
    pub fn private_key(&self) -> PathBuf {
        self.data_dir.join("private.key")
    }
}

/// Atomically replaces `path` with `bytes` (temp file in the same directory +
/// rename). Never leaves a half-written file behind.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Refused(format!("{} has no parent directory", path.display())))?;
    let name = path
        .file_name()
        .ok_or_else(|| Error::Refused(format!("{} has no file name", path.display())))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".heimdall-tmp-{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let mut file = platform::create_file(&tmp, mode, false)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        platform::set_mode(&tmp, mode)?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(Error::io(path, e));
    }
    Ok(())
}

/// What a bundle says about itself, for the operator to compare with the pin.
#[derive(Debug, Clone, Serialize)]
pub struct BundleInfo {
    pub key_id: String,
    pub sequence: u64,
    /// Authority keys besides the signing one.
    pub authorities: usize,
    /// Publishers trusted through other signature formats.
    #[serde(skip_serializing_if = "is_zero")]
    pub publishers: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl BundleInfo {
    fn new(key_id: String, sequence: u64, snapshot: &Snapshot) -> BundleInfo {
        let count = |suffix: &str| {
            let names = snapshot.authority_files.keys();
            names.filter(|n| n.ends_with(suffix)).count()
        };
        BundleInfo {
            key_id,
            sequence,
            authorities: count(".pub"),
            publishers: count(publisher::SUFFIX),
        }
    }
}

pub fn create_private_dir(path: &Path) -> Result<()> {
    platform::create_private_dir(path).map_err(|e| Error::io(path, e))
}

/// Unknown fields are rejected: a typo in a hand-edited list must not silently
/// become "nothing is revoked".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocations {
    pub version: u32,
    #[serde(default)]
    pub keys: Vec<RevokedKey>,
    #[serde(default)]
    pub documents: Vec<RevokedDocument>,
}

impl Default for Revocations {
    fn default() -> Self {
        Revocations {
            version: 1,
            keys: Vec::new(),
            documents: Vec::new(),
        }
    }
}

fn is_sha256_id(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

impl Revocations {
    fn validate(&self) -> std::result::Result<(), String> {
        if self.version != 1 {
            return Err("unsupported version".into());
        }
        if let Some(k) = self.keys.iter().find(|k| !is_sha256_id(&k.key_id)) {
            return Err(format!("malformed key_id `{}`", k.key_id));
        }
        if let Some(d) = self.documents.iter().find(|d| !is_sha256_id(&d.digest)) {
            return Err(format!("malformed digest `{}`", d.digest));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedKey {
    pub key_id: String,
    pub revoked_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedDocument {
    /// `sha256:<hex>` digest of the revoked content.
    pub digest: String,
    pub path: String,
    pub revoked_at: u64,
}

impl Revocations {
    pub fn key_revoked(&self, key_id: &str) -> bool {
        self.keys.iter().any(|k| k.key_id == key_id)
    }

    pub fn digest_revoked(&self, hex_digest: &str) -> bool {
        let wanted = format!("sha256:{hex_digest}");
        self.documents.iter().any(|d| d.digest == wanted)
    }
}

/// The state of the anchor for one store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorStatus {
    /// No anchor: replacing the authority or rolling the store back is not
    /// detected.
    Absent,
    Active {
        /// `None` when the store itself does not verify.
        min_sequence: Option<u64>,
        /// Seals made since the anchor was last raised: a rollback within that
        /// range is not detected.
        behind_by: u64,
    },
    /// The anchor cannot be believed, or it rejects this store.
    Failed(String),
}

pub struct TrustStore {
    pub paths: Paths,
}

impl TrustStore {
    pub fn new(paths: Paths) -> TrustStore {
        TrustStore { paths }
    }

    pub fn is_initialized(&self) -> bool {
        self.paths.public_key().exists() && self.paths.private_key().exists()
    }

    /// Creates the operator's signing authority, with the private key sealed
    /// under `passphrase`. Refuses to overwrite one. Returns the new key id.
    pub fn init(&self, passphrase: &[u8], kdf: KdfParams) -> Result<String> {
        let p = &self.paths;
        if p.private_key().exists() || p.public_key().exists() {
            return Err(Error::AlreadyInitialized(
                p.config_dir.display().to_string(),
            ));
        }
        check_passphrase(passphrase)?;
        create_private_dir(&p.data_dir)?;
        for dir in [
            &p.config_dir,
            &p.trust_dir(),
            &p.authorities_dir(),
            &p.policies_dir(),
            &p.adapters_dir(),
            &p.audit_dir(),
        ] {
            create_private_dir(dir)?;
        }
        let key = crypto::generate_signing_key()?;
        let seed = zeroize::Zeroizing::new(key.to_bytes());
        let sealed = keyfile::encrypt(&seed, passphrase, kdf)?;

        // Private key first, created exclusively with mode 0600.
        let private_path = p.private_key();
        let mut file = platform::create_file(&private_path, 0o600, true)
            .map_err(|e| Error::io(&private_path, e))?;
        file.write_all(sealed.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| Error::io(&private_path, e))?;

        let public = key.verifying_key();
        write_atomic(
            &p.public_key(),
            crypto::encode_public_key(&public).as_bytes(),
            0o644,
        )?;
        write_atomic(
            &p.config_file(),
            Config::default().to_text()?.as_bytes(),
            0o644,
        )?;
        write_atomic(
            &p.revocations(),
            b"{\"version\":1,\"keys\":[],\"documents\":[]}\n",
            0o644,
        )?;
        self.seal(&key)?;
        Ok(crypto::key_id(&public))
    }

    pub fn load_public(&self) -> Result<VerifyingKey> {
        let path = self.paths.public_key();
        let text = fs::read_to_string(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotInitialized,
            _ => Error::io(&path, e),
        })?;
        crypto::decode_public_key(&text)
    }

    fn read_private_file(&self) -> Result<String> {
        let path = self.paths.private_key();
        let meta = fs::metadata(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotInitialized,
            _ => Error::io(&path, e),
        })?;
        if let Some(mode) = platform::mode_of(&meta).filter(|m| m & 0o077 != 0) {
            return Err(Error::Refused(format!(
                "{} is accessible by other users (mode {mode:o}); run `chmod 600`",
                path.display(),
            )));
        }
        fs::read_to_string(&path).map_err(|e| Error::io(&path, e))
    }

    /// How the private key is stored on disk.
    pub fn key_format(&self) -> Result<Format> {
        Ok(keyfile::detect(&self.read_private_file()?))
    }

    /// Unlocks the private key. A key stored in the legacy plaintext format is
    /// never used to sign: it must be migrated with `key protect` first.
    pub fn load_signing_key(&self, passphrase: &[u8]) -> Result<SigningKey> {
        let text = zeroize::Zeroizing::new(self.read_private_file()?);
        match keyfile::detect(&text) {
            Format::Encrypted => {}
            Format::Legacy => {
                return Err(Error::Refused(
                    "the private key is stored unencrypted; run `heim key protect` to set a passphrase".into(),
                ));
            }
            Format::Unknown => return Err(Error::BadKey("unrecognized private key file".into())),
        }
        let seed = keyfile::decrypt(&text, passphrase)?;
        let key = SigningKey::from_bytes(&seed);
        self.ensure_matches_public(&key)?;
        Ok(key)
    }

    /// The unlocked key must be the one whose public half is trusted.
    pub(crate) fn ensure_matches_public(&self, key: &SigningKey) -> Result<()> {
        if self.load_public()?.as_bytes() != key.verifying_key().as_bytes() {
            return Err(Error::BadKey(
                "the private key does not match trust/public.key".into(),
            ));
        }
        Ok(())
    }

    fn write_private(&self, sealed: &str) -> Result<()> {
        write_atomic(&self.paths.private_key(), sealed.as_bytes(), 0o600)
    }

    /// Migrates a legacy plaintext key to an encrypted one. The key id does not
    /// change. The new file is decrypted back and compared before replacing the
    /// old one, and no copy of the plaintext is kept.
    pub fn protect(&self, passphrase: &[u8], kdf: KdfParams) -> Result<String> {
        check_passphrase(passphrase)?;
        let text = zeroize::Zeroizing::new(self.read_private_file()?);
        if keyfile::detect(&text) != Format::Legacy {
            return Err(Error::Refused(
                "the private key is not in the legacy plaintext format (use `heim key passwd` to change its passphrase)".into(),
            ));
        }
        let seed = keyfile::read_legacy(&text)?;
        self.reseal(&seed, passphrase, kdf)
    }

    /// Re-encrypts the key under a new passphrase.
    pub fn change_passphrase(&self, old: &[u8], new: &[u8], kdf: KdfParams) -> Result<String> {
        check_passphrase(new)?;
        let key = self.load_signing_key(old)?;
        let seed = zeroize::Zeroizing::new(key.to_bytes());
        self.reseal(&seed, new, kdf)
    }

    fn reseal(&self, seed: &[u8; 32], passphrase: &[u8], kdf: KdfParams) -> Result<String> {
        let key = SigningKey::from_bytes(seed);
        self.ensure_matches_public(&key)?;
        let sealed = zeroize::Zeroizing::new(keyfile::encrypt(seed, passphrase, kdf)?);
        // Round trip before touching the existing file.
        let back = keyfile::decrypt(&sealed, passphrase)?;
        if back.as_slice() != seed.as_slice() {
            return Err(Error::BadKey(
                "re-encryption self-check failed; the key file was not modified".into(),
            ));
        }
        self.write_private(&sealed)?;
        Ok(crypto::key_id(&key.verifying_key()))
    }

    /// Reads `config.toml` strictly. A missing file means the defaults (which
    /// are the most conservative values); a malformed one is an error.
    pub fn load_config(&self) -> Result<Config> {
        let path = self.paths.config_file();
        match read_capped(&path) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::Config("config.toml is not valid UTF-8".into()))?;
                Config::parse(&text)
            }
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                Ok(Config::default())
            }
            Err(e) => Err(e),
        }
    }

    /// Reads the files the manifest covers, once.
    pub fn read_snapshot(&self) -> Result<Snapshot> {
        let public_key = read_capped(&self.paths.public_key()).map_err(|e| match e {
            Error::Io { ref source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                Error::NotInitialized
            }
            other => other,
        })?;
        let revocations = match read_capped(&self.paths.revocations()) {
            Ok(b) => Some(b),
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let dir = self.paths.authorities_dir();
        let mut authority_files = BTreeMap::new();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|e| Error::io(&dir, e))?;
                    let path = entry.path();
                    let name = entry
                        .file_name()
                        .to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            Error::StoreIntegrity(format!(
                                "trust/authorities/{}: file name is not UTF-8",
                                shown(&entry.file_name().to_string_lossy())
                            ))
                        })?;
                    let kind = fs::symlink_metadata(&path)
                        .map_err(|e| Error::io(&path, e))?
                        .file_type();
                    if !kind.is_file() || !manifest::is_valid_file_name(&name) {
                        return Err(Error::StoreIntegrity(format!(
                            "trust/authorities/{}: only plain files with simple names are allowed",
                            shown(&name)
                        )));
                    }
                    if authority_files.len() >= manifest::MAX_AUTHORITY_FILES {
                        return Err(Error::StoreIntegrity("too many authority files".into()));
                    }
                    authority_files.insert(name, read_capped(&path)?);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(&dir, e)),
        }
        Ok(Snapshot {
            public_key,
            revocations,
            authority_files,
        })
    }

    fn read_manifest_text(&self) -> Result<Option<String>> {
        let path = self.paths.manifest();
        match read_capped(&path) {
            Ok(b) => String::from_utf8(b)
                .map(Some)
                .map_err(|_| Error::StoreIntegrity("manifest is not valid UTF-8".into())),
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Checks a snapshot against the signed manifest. Every problem found is
    /// listed; `Ok` means the manifest is well formed, signed by the key in
    /// `public.key`, and describes exactly this snapshot.
    pub fn check_snapshot(snapshot: &Snapshot, manifest_text: Option<&str>) -> Result<Manifest> {
        let Some(text) = manifest_text else {
            return Err(Error::StoreIntegrity(
                "the trust store is not sealed (no manifest); run `heim store seal`".into(),
            ));
        };
        let m = Manifest::parse(text)?;
        let public = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))
            .map_err(|e| Error::StoreIntegrity(format!("trust/public.key: {e}")))?;
        let mut problems = Vec::new();
        if !crypto::verify(&public, &m.signed_message(), &m.signature) {
            problems.push(
                "the manifest signature is not valid for the key in trust/public.key".to_owned(),
            );
        }
        if m.authority != crypto::key_id(&public) {
            problems.push("the manifest names a different authority than trust/public.key".into());
        }
        problems.extend(snapshot.differences(&m));
        if problems.is_empty() {
            Ok(m)
        } else {
            Err(Error::StoreIntegrity(problems.join("; ")))
        }
    }

    /// Integrity of the store as it is on disk right now. For reports; use
    /// [`TrustStore::load_verified`] to actually use the contents.
    pub fn integrity(&self) -> Result<Manifest> {
        let snapshot = self.read_snapshot()?;
        Self::check_snapshot(&snapshot, self.read_manifest_text()?.as_deref())
    }

    /// Holds a verified manifest against the anchor, when there is one.
    pub fn check_anchor(&self, manifest: &Manifest) -> Result<()> {
        let Some(source) = &self.paths.anchor else {
            return Ok(());
        };
        match source.load()? {
            None => Ok(()),
            Some(anchor) => anchor
                .check(&manifest.authority, manifest.sequence)
                .map_err(Error::Anchor),
        }
    }

    /// How this store stands against the anchor. For reports: the checks that
    /// decide trust are in [`TrustStore::load_verified`].
    pub fn anchor_status(&self) -> AnchorStatus {
        let Some(source) = &self.paths.anchor else {
            return AnchorStatus::Absent;
        };
        let anchor = match source.load() {
            Ok(None) => return AnchorStatus::Absent,
            Ok(Some(anchor)) => anchor,
            Err(e) => return AnchorStatus::Failed(e.to_string()),
        };
        // A store that fails its own check is reported as such; only the
        // anchor itself is judged here.
        let Ok(manifest) = self.integrity() else {
            return AnchorStatus::Active {
                behind_by: 0,
                min_sequence: None,
            };
        };
        match anchor.check(&manifest.authority, manifest.sequence) {
            Err(why) => AnchorStatus::Failed(Error::Anchor(why).to_string()),
            Ok(()) => {
                let min = anchor.entry(&manifest.authority).map(|e| e.min_sequence);
                AnchorStatus::Active {
                    behind_by: min.map_or(0, |m| manifest.sequence - m),
                    min_sequence: min,
                }
            }
        }
    }

    /// The authorities and revocations of a store whose manifest verified and
    /// that the anchor accepts. The bytes that were checked are the bytes that
    /// are parsed.
    pub fn load_verified(&self) -> Result<(HashMap<String, VerifyingKey>, Revocations)> {
        let snapshot = self.read_snapshot()?;
        let manifest = Self::check_snapshot(&snapshot, self.read_manifest_text()?.as_deref())?;
        self.check_anchor(&manifest)?;
        Ok((
            parse_authorities(&snapshot)?,
            parse_revocations(snapshot.revocations.as_deref())?,
        ))
    }

    /// The publishers trusted through other signature formats, from a store
    /// that passed the same checks as [`TrustStore::load_verified`].
    pub fn load_external(&self) -> Result<External> {
        let snapshot = self.read_snapshot()?;
        let manifest = Self::check_snapshot(&snapshot, self.read_manifest_text()?.as_deref())?;
        self.check_anchor(&manifest)?;
        parse_external(&snapshot)
    }

    /// Writes the public half of the store to `dir/trust/` so that CI and other
    /// machines can verify without the private key or this store: `public.key`,
    /// `authorities/`, `revocations.json` and the signed `manifest`. Refuses a
    /// store that is not sealed or does not match its manifest. Replaces a
    /// bundle made earlier in the same place, and nothing else.
    pub fn export_bundle(&self, dir: &Path) -> Result<BundleInfo> {
        let snapshot = self.read_snapshot()?;
        let text = self.read_manifest_text()?;
        let manifest = Self::check_snapshot(&snapshot, text.as_deref())?;
        self.check_anchor(&manifest)?;
        parse_authorities(&snapshot)?;
        parse_external(&snapshot)?;
        let public = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))?;

        let trust = dir.join("trust");
        match fs::symlink_metadata(&trust) {
            Ok(m) if m.is_dir() && trust.join("manifest").is_file() => {
                fs::remove_dir_all(&trust).map_err(|e| Error::io(&trust, e))?;
            }
            Ok(_) => {
                return Err(Error::Refused(format!(
                    "{} exists and is not a bundle made by `heim bundle export`; choose another folder",
                    trust.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(&trust, e)),
        }
        let authorities = trust.join("authorities");
        fs::create_dir_all(&authorities).map_err(|e| Error::io(&authorities, e))?;
        write_atomic(&trust.join("public.key"), &snapshot.public_key, 0o644)?;
        if let Some(rev) = &snapshot.revocations {
            write_atomic(&trust.join("revocations.json"), rev, 0o644)?;
        }
        for (name, bytes) in &snapshot.authority_files {
            write_atomic(&authorities.join(name), bytes, 0o644)?;
        }
        write_atomic(
            &trust.join("manifest"),
            text.unwrap_or_default().as_bytes(),
            0o644,
        )?;
        Ok(BundleInfo::new(
            crypto::key_id(&public),
            manifest.sequence,
            &snapshot,
        ))
    }

    /// Opens an exported bundle for verification. The manifest must be signed
    /// by the key in the bundle, describe exactly its files, and that key must
    /// be `pin`: without a pin anyone who can edit the bundle could replace it
    /// whole. `min_sequence` rejects an older (rolled-back) bundle.
    pub fn open_bundle(
        dir: &Path,
        pin: &str,
        min_sequence: Option<u64>,
    ) -> Result<(HashMap<String, VerifyingKey>, Revocations, BundleInfo)> {
        let (snapshot, info) = Self::open_bundle_snapshot(dir, pin, min_sequence)?;
        Ok((
            parse_authorities(&snapshot)?,
            parse_revocations(snapshot.revocations.as_deref())?,
            info,
        ))
    }

    /// The publishers of a bundle, after the checks of
    /// [`TrustStore::open_bundle`].
    pub fn open_bundle_external(
        dir: &Path,
        pin: &str,
        min_sequence: Option<u64>,
    ) -> Result<External> {
        let (snapshot, _) = Self::open_bundle_snapshot(dir, pin, min_sequence)?;
        parse_external(&snapshot)
    }

    fn open_bundle_snapshot(
        dir: &Path,
        pin: &str,
        min_sequence: Option<u64>,
    ) -> Result<(Snapshot, BundleInfo)> {
        let store = TrustStore::new(Paths::for_bundle(dir));
        let snapshot = store.read_snapshot().map_err(|e| match e {
            Error::NotInitialized => Error::StoreIntegrity(format!(
                "{} is not a trust bundle (no trust/public.key); create one with `heim bundle export`",
                dir.display()
            )),
            other => other,
        })?;
        let text = store.read_manifest_text()?;
        let manifest = Self::check_snapshot(&snapshot, text.as_deref())?;
        let public = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))?;
        let key_id = crypto::key_id(&public);
        let wanted = pin.trim();
        let wanted = if wanted.contains(':') {
            wanted.to_owned()
        } else {
            format!("sha256:{wanted}")
        };
        if key_id != wanted {
            return Err(Error::StoreIntegrity(format!(
                "the bundle is signed by {key_id}, not by the pinned {wanted}; refusing to trust it"
            )));
        }
        if let Some(min) = min_sequence.filter(|m| manifest.sequence < *m) {
            return Err(Error::StoreIntegrity(format!(
                "the bundle is at sequence {}, older than the required {min}; export a newer one",
                manifest.sequence
            )));
        }
        let info = BundleInfo::new(key_id, manifest.sequence, &snapshot);
        Ok((snapshot, info))
    }

    /// Reads a bundle's manifest and checks it, without a pin: for `bundle info`.
    pub fn describe_bundle(dir: &Path) -> Result<BundleInfo> {
        let store = TrustStore::new(Paths::for_bundle(dir));
        let snapshot = store.read_snapshot()?;
        let text = store.read_manifest_text()?;
        let manifest = Self::check_snapshot(&snapshot, text.as_deref())?;
        let public = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))?;
        Ok(BundleInfo::new(
            crypto::key_id(&public),
            manifest.sequence,
            &snapshot,
        ))
    }

    /// Signs the current contents of the store. The caller must have unlocked
    /// the authority key (which needs the passphrase). Refuses to bless a store
    /// whose files do not parse.
    pub fn seal(&self, key: &SigningKey) -> Result<u64> {
        self.ensure_matches_public(key)?;
        let snapshot = self.read_snapshot()?;
        parse_authorities(&snapshot)?;
        parse_external(&snapshot)?;
        let last = self
            .read_manifest_text()
            .ok()
            .flatten()
            .and_then(|t| Manifest::parse(&t).ok());
        let previous = last.as_ref().map_or(0, |m| m.sequence);
        self.check_seal(&key.verifying_key())?;
        let sequence = previous.saturating_add(1);
        let manifest = snapshot
            .describe(sequence, &crypto::key_id(&key.verifying_key()))
            .sign(key);
        write_atomic(&self.paths.manifest(), manifest.to_text().as_bytes(), 0o644)?;
        Ok(sequence)
    }

    /// Whether the authority `public` may seal the store as it is. With an
    /// anchor, never build on a store older than it allows, or on one whose
    /// history is gone: sealing would bless a rollback.
    pub fn check_seal(&self, public: &VerifyingKey) -> Result<()> {
        let Some(source) = &self.paths.anchor else {
            return Ok(());
        };
        let Some(anchor) = source.load()? else {
            return Ok(());
        };
        let Some(entry) = anchor.entry(&crypto::key_id(public)) else {
            return Ok(());
        };
        // Only a sequence this authority really signed counts.
        let signed = self
            .read_manifest_text()
            .ok()
            .flatten()
            .and_then(|t| Manifest::parse(&t).ok())
            .filter(|m| crypto::verify(public, &m.signed_message(), &m.signature))
            .map_or(0, |m| m.sequence);
        if signed < entry.min_sequence {
            return Err(Error::Anchor(format!(
                "the last sealed sequence is {signed}, older than the anchored {}; refusing to seal it. Check trust/ (above all revocations.json); if it is what you want, lower min_sequence in {} first",
                entry.min_sequence,
                source.path.display()
            )));
        }
        Ok(())
    }

    /// Every key allowed to authorize documents, indexed by key id. Reads the
    /// files WITHOUT checking the manifest: for reports and tests only.
    pub fn load_authorities(&self) -> Result<HashMap<String, VerifyingKey>> {
        parse_authorities(&self.read_snapshot()?)
    }

    /// Reads `revocations.json` WITHOUT checking the manifest.
    pub fn load_revocations(&self) -> Result<Revocations> {
        parse_revocations(self.read_snapshot()?.revocations.as_deref())
    }

    /// Writes `revocations.json`. Does not re-seal: the caller must call
    /// [`TrustStore::seal`], otherwise the store fails its integrity check.
    pub fn save_revocations(&self, rev: &Revocations) -> Result<()> {
        let mut text =
            serde_json::to_string_pretty(rev).map_err(|e| Error::Config(e.to_string()))?;
        text.push('\n');
        write_atomic(&self.paths.revocations(), text.as_bytes(), 0o644)
    }

    /// Revokes a document digest (idempotent) and re-seals the store. Needs the
    /// unlocked authority key, and refuses to build on a store that fails its
    /// integrity check.
    pub fn revoke_document(
        &self,
        key: &SigningKey,
        hex_digest: &str,
        path: &str,
        now: u64,
    ) -> Result<bool> {
        self.revoke_all(key, &[(hex_digest.to_owned(), path.to_owned())], now)
    }

    /// Like [`TrustStore::revoke_document`] for several, sealed once. A digest
    /// is that of a document, or of one signature ([`SigFile::id`]).
    ///
    /// [`SigFile::id`]: crate::signature::SigFile::id
    pub fn revoke_all(
        &self,
        key: &SigningKey,
        digests: &[(String, String)],
        now: u64,
    ) -> Result<bool> {
        let (_, mut rev) = self.load_verified()?;
        let before = rev.documents.len();
        for (hex_digest, path) in digests {
            if !rev.digest_revoked(hex_digest) {
                rev.documents.push(RevokedDocument {
                    digest: format!("sha256:{hex_digest}"),
                    path: path.clone(),
                    revoked_at: now,
                });
            }
        }
        if rev.documents.len() == before {
            return Ok(false);
        }
        self.save_revocations(&rev)?;
        self.seal(key)?;
        Ok(true)
    }

    /// Revokes a whole authority key (idempotent) and re-seals. Every
    /// document it signed stops being trusted.
    pub fn revoke_key(&self, key: &SigningKey, key_id: &str, now: u64) -> Result<bool> {
        if !is_sha256_id(key_id) {
            return Err(Error::Refused(format!(
                "`{key_id}` is not a key id (expected sha256:<64 hex digits>)"
            )));
        }
        let (_, mut rev) = self.load_verified()?;
        if rev.key_revoked(key_id) {
            return Ok(false);
        }
        rev.keys.push(RevokedKey {
            key_id: key_id.to_owned(),
            revoked_at: now,
        });
        self.save_revocations(&rev)?;
        self.seal(key)?;
        Ok(true)
    }

    /// The local authority and every `authorities/*.pub`, as they are on disk
    /// (no manifest check: for listing and confirmation prompts).
    pub fn list_authorities(&self) -> Result<Vec<AuthorityEntry>> {
        let snapshot = self.read_snapshot()?;
        let own = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))?;
        let mut out = vec![AuthorityEntry {
            name: None,
            key_id: crypto::key_id(&own),
        }];
        for (name, bytes) in &snapshot.authority_files {
            if !name.ends_with(".pub") {
                continue;
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| Error::Config(format!("trust/authorities/{name}: not UTF-8")))?;
            let k = crypto::decode_public_key(text)
                .map_err(|e| Error::Config(format!("trust/authorities/{name}: {e}")))?;
            out.push(AuthorityEntry {
                name: Some(name.clone()),
                key_id: crypto::key_id(&k),
            });
        }
        Ok(out)
    }

    /// Adds a trusted authority from the text of its public key and re-seals.
    /// `name` becomes `trust/authorities/<name>.pub`. Returns the new key id.
    pub fn add_authority(&self, key: &SigningKey, name: &str, public_text: &str) -> Result<String> {
        let file = authority_file_name(name)?;
        let new_key = crypto::decode_public_key(public_text)
            .map_err(|e| Error::Refused(format!("not a valid public key: {e}")))?;
        let key_id = crypto::key_id(&new_key);
        let (known, rev) = self.load_verified()?;
        if known.contains_key(&key_id) {
            return Err(Error::Refused(format!(
                "{key_id} is already a trusted authority"
            )));
        }
        if rev.key_revoked(&key_id) {
            return Err(Error::Refused(format!(
                "{key_id} is on the revocation list; adding it would not make it trusted"
            )));
        }
        let path = self.paths.authorities_dir().join(&file);
        if path.symlink_metadata().is_ok() {
            return Err(Error::Refused(format!("{file} already exists")));
        }
        create_private_dir(&self.paths.authorities_dir())?;
        write_atomic(&path, crypto::encode_public_key(&new_key).as_bytes(), 0o644)?;
        self.seal(key)?;
        Ok(key_id)
    }

    /// Removes an additional authority, selected by file name or key id, and
    /// re-seals. The local authority cannot be removed. Returns the key id.
    pub fn remove_authority(&self, key: &SigningKey, selector: &str) -> Result<String> {
        self.load_verified()?;
        let wanted_file = authority_file_name(selector).ok();
        let matches: Vec<AuthorityEntry> = self
            .list_authorities()?
            .into_iter()
            .filter(|a| a.name.is_some() && (a.name == wanted_file || a.key_id == selector))
            .collect();
        let Some(first) = matches.first() else {
            return Err(Error::Refused(format!(
                "no additional authority matches `{selector}` (the local authority cannot be removed)"
            )));
        };
        let key_id = first.key_id.clone();
        for m in &matches {
            let name = m.name.as_deref().unwrap_or_default();
            let path = self.paths.authorities_dir().join(name);
            fs::remove_file(&path).map_err(|e| Error::io(&path, e))?;
        }
        self.seal(key)?;
        Ok(key_id)
    }

    /// Trusts a publisher of another signature format and re-seals.
    pub fn add_publisher(&self, key: &SigningKey, new: &Publisher) -> Result<()> {
        let text = new.to_text()?;
        self.load_external()?;
        let path = self.paths.authorities_dir().join(new.file_name());
        if path.symlink_metadata().is_ok() {
            return Err(Error::Refused(format!(
                "{} already exists; remove it first",
                new.file_name()
            )));
        }
        create_private_dir(&self.paths.authorities_dir())?;
        write_atomic(&path, text.as_bytes(), 0o644)?;
        self.seal(key)?;
        Ok(())
    }

    /// Writes `publisher` whether or not there is one with its name, and
    /// re-seals.
    pub fn put_publisher(&self, key: &SigningKey, publisher: &Publisher) -> Result<()> {
        let text = publisher.to_text()?;
        self.load_external()?;
        create_private_dir(&self.paths.authorities_dir())?;
        let path = self.paths.authorities_dir().join(publisher.file_name());
        write_atomic(&path, text.as_bytes(), 0o644)?;
        self.seal(key)?;
        Ok(())
    }

    /// Stops trusting a publisher and re-seals.
    pub fn remove_publisher(&self, key: &SigningKey, name: &str) -> Result<()> {
        let external = self.load_external()?;
        let Some(found) = external.publishers.iter().find(|p| p.name == name) else {
            return Err(Error::Refused(format!("no publisher is named `{name}`")));
        };
        let path = self.paths.authorities_dir().join(found.file_name());
        fs::remove_file(&path).map_err(|e| Error::io(&path, e))?;
        self.seal(key)?;
        Ok(())
    }

    /// Installs or replaces the Sigstore trusted root and re-seals.
    pub fn set_sigstore_root(&self, key: &SigningKey, root: &SigstoreRoot) -> Result<()> {
        let text = root.to_text()?;
        self.load_verified()?;
        create_private_dir(&self.paths.authorities_dir())?;
        let path = self.paths.authorities_dir().join(publisher::ROOT_FILE);
        write_atomic(&path, text.as_bytes(), 0o644)?;
        self.seal(key)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityEntry {
    /// `None` for the local authority, else the file name in `authorities/`.
    pub name: Option<String>,
    pub key_id: String,
}

/// `colleague` and `colleague.pub` both mean `colleague.pub`.
pub fn authority_file_name(name: &str) -> Result<String> {
    let file = if name.ends_with(".pub") {
        name.to_owned()
    } else {
        format!("{name}.pub")
    };
    if !manifest::is_valid_file_name(&file) || file == ".pub" {
        return Err(Error::Refused(format!(
            "`{name}` is not a valid authority name (letters, digits, `.`, `_`, `-`; at most 128 characters)"
        )));
    }
    Ok(file)
}

/// A file name from the store, made safe to print and to hand to an agent:
/// escaped, and cut short, so it cannot carry a sentence.
fn shown(name: &str) -> String {
    shown_up_to(name, 40)
}

pub(crate) fn shown_up_to(name: &str, max: usize) -> String {
    let escaped: String = name
        .chars()
        .take(max)
        .flat_map(char::escape_debug)
        .collect();
    if name.chars().count() > max {
        format!("{escaped}...")
    } else {
        escaped
    }
}

const MAX_STORE_FILE: u64 = 8 * 1024 * 1024;

pub(crate) fn read_capped(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut buf = Vec::new();
    file.take(MAX_STORE_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::io(path, e))?;
    if buf.len() as u64 > MAX_STORE_FILE {
        return Err(Error::StoreIntegrity(format!(
            "{} is larger than {} bytes",
            path.display(),
            MAX_STORE_FILE
        )));
    }
    Ok(buf)
}

/// The local authority plus every `*.pub`; anything unreadable is an error.
fn parse_authorities(snapshot: &Snapshot) -> Result<HashMap<String, VerifyingKey>> {
    let mut map = HashMap::new();
    let own = crypto::decode_public_key(&String::from_utf8_lossy(&snapshot.public_key))?;
    map.insert(crypto::key_id(&own), own);
    for (name, bytes) in &snapshot.authority_files {
        if !name.ends_with(".pub") {
            continue;
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::Config(format!("trust/authorities/{name}: not UTF-8")))?;
        let key = crypto::decode_public_key(text)
            .map_err(|e| Error::Config(format!("trust/authorities/{name}: {e}")))?;
        map.insert(crypto::key_id(&key), key);
    }
    Ok(map)
}

/// Publishers of other formats and what they need; anything malformed is an
/// error.
fn parse_external(snapshot: &Snapshot) -> Result<External> {
    let mut out = External {
        revocations: parse_revocations(snapshot.revocations.as_deref())?,
        ..External::default()
    };
    for (file, bytes) in &snapshot.authority_files {
        let named = |e: Error| Error::Config(format!("trust/authorities/{file}: {e}"));
        let text = || {
            std::str::from_utf8(bytes)
                .map_err(|_| Error::Config(format!("trust/authorities/{file}: not UTF-8")))
        };
        if let Some(name) = file.strip_suffix(publisher::SUFFIX) {
            out.publishers
                .push(Publisher::parse(name, text()?).map_err(named)?);
        } else if file == publisher::ROOT_FILE {
            out.sigstore_root = Some(SigstoreRoot::parse(text()?).map_err(named)?);
        }
    }
    Ok(out)
}

fn parse_revocations(bytes: Option<&[u8]>) -> Result<Revocations> {
    let Some(bytes) = bytes else {
        return Ok(Revocations::default());
    };
    let rev: Revocations = serde_json::from_slice(bytes)
        .map_err(|e| Error::Config(format!("revocations.json: {e}")))?;
    rev.validate()
        .map_err(|m| Error::Config(format!("revocations.json: {m}")))?;
    Ok(rev)
}

/// The CLI also enforces this; the library repeats it so no caller can create a
/// key sealed under an empty or trivially short passphrase.
pub fn check_passphrase(passphrase: &[u8]) -> Result<()> {
    let chars = std::str::from_utf8(passphrase)
        .map(|t| t.chars().count())
        .unwrap_or(passphrase.len());
    if chars < keyfile::MIN_PASSPHRASE_CHARS {
        return Err(Error::Refused(format!(
            "the passphrase must have at least {} characters",
            keyfile::MIN_PASSPHRASE_CHARS
        )));
    }
    Ok(())
}
