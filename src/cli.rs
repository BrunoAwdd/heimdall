//! Command-line interface (RFC §10).

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::adapters::{self, AdapterRecord, Agent};
use crate::anchor::Anchor;
use crate::audit::{AuditReport, EventLog};
use crate::crypto;
use crate::error::{Error, Result};
use crate::external::{ExternalVerifier, Format as ExternalFormat};
use crate::global::{self, GlobalReport, Origin, PlaceScan};
use crate::keyfile::{Format, KdfParams};
use crate::launcher;
use crate::manifest::Manifest;
use crate::platform;
use crate::policy::{self, BlockState, Outcome};
use crate::project;
use crate::publisher::{DEFAULT_ROOT_MAX_AGE_DAYS, Method, Publisher, PublisherScope};
use crate::references::{self, RefStatus};
use crate::review;
use crate::scan::{self, ScanReport, Triage};
use crate::signature::{ScopeKind, SignPlan};
use crate::skill::{self, SkillState};
use crate::trust_store::{
    AnchorStatus, Paths, TrustStore, authority_file_name, check_passphrase, shown_up_to,
    write_atomic,
};
use crate::verifier::{Report, TrustState, Verifier};
use zeroize::Zeroizing;

mod approve;
mod settings;
mod skills;

#[derive(Parser)]
#[command(
    name = "heim",
    version,
    about = "Cryptographic trust layer for AI agent instruction documents",
    after_help = "New here? Run `heim setup` in your own terminal: it guides the whole installation.\nAsking an AI agent for help? It can run `heim setup --plan` and `heim status`, then tell you what to type."
)]
pub struct Cli {
    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create the local signing authority and trust store. The private key is
    /// sealed under a passphrase you type on the terminal.
    Init {
        /// Read the passphrase from the first line of stdin instead of the
        /// terminal. For automation and tests only: whoever can write to stdin
        /// chooses the passphrase. Used by `init` alone; `sign` always asks you.
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Manage the private key's passphrase protection (interactive terminal only).
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Maintain the signed manifest that protects the trust store (interactive
    /// terminal only).
    Store {
        #[command(subcommand)]
        action: StoreAction,
    },
    /// Guided install, the one command most people need: creates your signing
    /// key if there is none, installs the policy and skill for the agents on
    /// this machine, signs the skills and seals the trust store. Shows the plan,
    /// asks once to confirm and once for your passphrase. Safe to run again.
    Setup {
        /// Which agents: a name, `auto` (those found on this machine) or `all`.
        #[arg(long, default_value = "auto")]
        agent: String,
        /// Only print what setup would do. Changes nothing and needs no
        /// terminal, so an AI agent can run it to explain the steps to you.
        #[arg(long)]
        plan: bool,
    },
    /// Install the global instruction policy into agent configuration. Most
    /// people want `heim setup` instead.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["agent", "file", "project"])))]
    Install {
        /// An agent name (claude, codex, opencode, gemini, qwen, grok, or one you
        /// registered), `auto` (only the agents found on this machine) or `all`.
        /// With --project: cursor, copilot or all.
        #[arg(long)]
        agent: Option<String>,
        /// Only for the repository in this folder, and for everybody who works
        /// in it: Cursor and GitHub Copilot, which have no file for all of
        /// your projects.
        #[arg(long, value_name = "DIR", conflicts_with = "file")]
        project: Option<PathBuf>,
        /// Any other agent: the markdown file it reads global instructions from.
        /// Needs --name; the policy block is written into that file.
        #[arg(long, requires = "name", conflicts_with = "agent")]
        file: Option<PathBuf>,
        /// Name to register the --file agent under (a-z, 0-9, `-`).
        #[arg(long, requires = "file")]
        name: Option<String>,
        /// Folder the agent loads skills from; the skill goes to <dir>/heimdall/SKILL.md.
        #[arg(long, requires = "file")]
        skill_dir: Option<PathBuf>,
    },
    /// Sign a document (interactive terminal only).
    Sign {
        /// One or more documents: you confirm once and type the passphrase once.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// `path` binds to this exact location; `name` binds to the file name only.
        #[arg(long, value_enum, default_value = "path")]
        scope: ScopeArg,
        /// Make the authorization expire after this many days.
        #[arg(long)]
        expires_in_days: Option<u64>,
        /// Also bind the files the document refers to (scripts it tells an agent
        /// to run) into the signature: changing one later makes the document
        /// TAMPERED. Without this flag they are listed but not covered.
        #[arg(long)]
        cover_referenced: bool,
        /// Ignore `default_expiry_days` from config.toml and sign without expiry.
        #[arg(long, conflicts_with = "expires_in_days")]
        no_expiry: bool,
    },
    /// Verify one document; the exit code encodes the trust state.
    Verify {
        /// The document; with `--format oms`, usually the signed folder.
        file: PathBuf,
        /// Which kind of signature to check. Only the one named is looked at.
        /// Formats other than `native` trust the signers listed by
        /// `heim publisher list`, and need a build that includes them. By
        /// default `native`, or `oms` inside a skill installed with `heim add`.
        #[arg(long, value_enum)]
        format: Option<FormatArg>,
        /// The signature file, when it is not next to the content under a
        /// usual name. Not for `--format native`.
        #[arg(long)]
        signature: Option<PathBuf>,
        #[command(flatten)]
        trust: TrustSource,
    },
    /// Recursively verify every instruction document under a directory.
    Audit {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Kinds of signature to accept, separated by commas. With `oms`, a
        /// signed folder is verified as a whole.
        #[arg(long, value_enum, value_delimiter = ',', default_value = "native")]
        format: Vec<FormatArg>,
        #[command(flatten)]
        trust: TrustSource,
    },
    /// Export or inspect a verify-only trust bundle for CI and other machines.
    Bundle {
        #[command(subcommand)]
        action: BundleAction,
    },
    /// Print a document as framed, escaped data plus a deterministic risk scan,
    /// for an agent (or you) to analyse as a security reviewer. Calls no model.
    Review { file: PathBuf },
    /// Triage every Markdown file under a directory as suspect (reads only:
    /// nothing is installed, executed or followed; never marks a file TRUSTED).
    /// Exit code: 0 all quiet, 20 some file needs a look, 21 high-risk findings.
    Scan {
        /// A folder (default: the current one).
        #[arg(conflicts_with = "global")]
        path: Option<PathBuf>,
        /// Scan what the agents on this machine load by themselves instead:
        /// global instructions, skills, commands, subagents, plugins, memory.
        #[arg(long)]
        global: bool,
        /// With --global: also the instruction files of the projects below
        /// this folder. Can be repeated.
        #[arg(long, value_name = "DIR", requires = "global")]
        root: Vec<PathBuf>,
        /// Also list the quiet files, and with --global every file.
        #[arg(long)]
        all: bool,
        /// Then ask your own agent CLI to judge the flagged files, started
        /// read-only (`claude` with no tools at all; `codex` in a read-only
        /// sandbox). It sees only framed, escaped review text.
        #[arg(long, value_enum)]
        ask: Option<AskArg>,
        /// Language of the agent's answer.
        #[arg(long, default_value = "English")]
        answer_in: String,
        /// Stop the agent if it has not answered after this many seconds.
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
    /// Remember what the agents on this machine load now, so that heim can tell
    /// when any of it changes: instructions, skills, plugins, hooks and MCP
    /// servers. Shows what is new since last time and signs the list with your
    /// key (interactive terminal, passphrase). Claude Code, Codex, Gemini CLI
    /// and Qwen Code then check it whenever a session starts. Nothing becomes
    /// TRUSTED by it.
    Approve {
        /// Do not touch the settings of the agents.
        #[arg(long, conflicts_with_all = ["block", "no_block"])]
        no_hook: bool,
        /// Optional, and off unless you ask for it: also stop every action of
        /// the agents while something they load is not as you approved it.
        /// `--block=claude` is for that agent alone. Stays on until --no-block.
        #[arg(long, value_name = "AGENTS", num_args = 0.., value_delimiter = ',', require_equals = true, conflicts_with = "no_block")]
        block: Option<Vec<String>>,
        /// Stop blocking, in every agent or in those you name. Approves
        /// nothing: what is new or changed is still reported.
        #[arg(long, value_name = "AGENTS", num_args = 0.., value_delimiter = ',', require_equals = true)]
        no_block: Option<Vec<String>>,
    },
    /// Show what changed since `heim approve` (reads only).
    /// Exit code: 0 nothing, 20 something changed.
    Changes {
        /// For the hooks of an agent: answer in the form it expects when a
        /// session starts, and say nothing when nothing changed.
        #[arg(long)]
        hook: bool,
        /// For the hooks of an agent, before an action: exit code 0 lets it
        /// pass, 2 stops it.
        #[arg(long, conflicts_with = "hook")]
        block: bool,
        /// Also show the lines that differ, for plugins whose approved version
        /// is still on disk. It prints what the files say: for you to read,
        /// not for an agent.
        #[arg(long, conflicts_with_all = ["hook", "block"])]
        diff: bool,
    },
    /// Show trust store and agent integration status.
    Status,
    /// See and change your settings: which agents to block or to warn, how long
    /// a check may take, what is logged, how long signatures last. Asks in your
    /// terminal; elsewhere it only shows them.
    Config,
    /// Revoke the current version of a document, or a whole authority key
    /// (interactive terminal only).
    #[command(group(clap::ArgGroup::new("target").required(true).args(["file", "key"])))]
    Revoke {
        file: Option<PathBuf>,
        /// Revoke an authority: everything it signed stops being trusted.
        #[arg(long, value_name = "KEY_ID")]
        key: Option<String>,
    },
    /// Check the optional root-owned anchor, which catches a replaced authority
    /// or a rolled-back trust store, and show the commands that set it up.
    /// Changes nothing and never asks for elevated rights.
    Anchor,
    /// List, add or remove the authorities whose signatures are trusted.
    Authority {
        #[command(subcommand)]
        action: AuthorityAction,
    },
    /// Find skills to install. Alone, lists the publishers heim knows; with a
    /// text, downloads their lists and shows the skills that match; with the
    /// address of a repository, lists every skill in it.
    Search {
        text: Option<String>,
        /// Use this catalog file instead of the built-in list.
        #[arg(long, value_name = "FILE")]
        catalog: Option<PathBuf>,
    },
    /// Download skills, check them and install them for your agents
    /// (interactive terminal, passphrase).
    Add {
        /// `<publisher>/<skill>`, for example `nvidia/cuopt`: signed by the
        /// publisher. Or the address of a repository or of a folder in it,
        /// then the names of the skills: heim shows what they contain and you
        /// sign them with your own key.
        #[arg(required = true)]
        skills: Vec<String>,
        /// An agent name, `auto` (the agents found here) or `all`.
        #[arg(long, default_value = "auto")]
        agent: String,
        /// Install below this folder instead, such as a project's
        /// `.claude/skills`.
        #[arg(long, conflicts_with = "agent")]
        dir: Option<PathBuf>,
        /// Use this catalog file instead of the built-in list.
        #[arg(long, value_name = "FILE")]
        catalog: Option<PathBuf>,
        /// Download, verify and show what would happen, but change nothing.
        /// Works without a terminal.
        #[arg(long)]
        plan: bool,
    },
    /// Replace installed skills with their latest version, after showing
    /// what changed (interactive terminal, passphrase).
    Update {
        /// Skills to update; all of them when none is named.
        skills: Vec<String>,
        /// Show what would change, but change nothing. Works without a terminal.
        #[arg(long)]
        plan: bool,
    },
    /// Delete a skill installed with `add` and stop trusting it (interactive
    /// terminal, passphrase).
    Remove { skill: String },
    /// List the skills installed with `add` and the trust state of each.
    List,
    /// List, add or remove the publishers trusted through other signature
    /// formats (OpenSSF Model Signing, Sigstore), each limited to a scope.
    Publisher {
        #[command(subcommand)]
        action: PublisherAction,
    },
    /// Remove the policy from agent configuration. Keys are never deleted.
    Uninstall {
        /// An agent name, or `all` (default).
        #[arg(long, default_value = "all")]
        agent: String,
        /// From the repository in this folder instead (see `install --project`).
        #[arg(long, value_name = "DIR", conflicts_with = "purge")]
        project: Option<PathBuf>,
        /// Also delete the trust store, audit log and PRIVATE KEY (all agents only;
        /// interactive terminal; irreversible).
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Subcommand)]
pub enum KeyAction {
    /// Encrypt a legacy plaintext private key under a new passphrase.
    /// The key id does not change; no plaintext copy is kept.
    Protect,
    /// Change the passphrase of an already encrypted private key.
    Passwd,
}

#[derive(Subcommand)]
pub enum AuthorityAction {
    /// Show the trusted authorities and whether the trust store verifies.
    List,
    /// Trust another authority's public key (interactive terminal, passphrase).
    Add {
        /// A public key file, as produced by another `heim init`
        /// (`trust/public.key`).
        file: PathBuf,
        /// Name for `trust/authorities/<name>.pub` (default: the file name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Stop trusting an additional authority, by name or key id (interactive
    /// terminal, passphrase). The local authority cannot be removed.
    Remove { selector: String },
}

#[derive(Subcommand)]
pub enum PublisherAction {
    /// Show the configured publishers and the age of the Sigstore root.
    List,
    /// Trust a publisher for a scope (interactive terminal, passphrase).
    #[command(group(clap::ArgGroup::new("who").required(true).args(["key", "ca", "identity"])))]
    Add {
        /// Your name for it: becomes `trust/authorities/<NAME>.publisher`.
        name: String,
        /// OMS: a PEM file with the publisher's public key.
        #[arg(long, value_name = "PEM")]
        key: Option<PathBuf>,
        /// OMS: a PEM file with the CA certificate. Trusts every signing
        /// certificate that CA issues.
        #[arg(long, value_name = "PEM")]
        ca: Option<PathBuf>,
        /// Sigstore: the exact identity in the certificate (an email address
        /// or a workflow URL).
        #[arg(long, requires = "issuer")]
        identity: Option<String>,
        /// Sigstore: the exact OIDC issuer that vouches for the identity.
        #[arg(long, requires = "identity", conflicts_with_all = ["key", "ca"])]
        issuer: Option<String>,
        /// What it may sign for: `name:<file or folder name>`, `under:<path>`,
        /// `content:sha256:<digest>` for one exact version, or `any`. Repeat it
        /// for more than one.
        #[arg(long, required = true)]
        scope: Vec<String>,
    },
    /// Stop trusting a publisher (interactive terminal, passphrase).
    Remove { name: String },
    /// Import the Sigstore `trusted_root.json` that you obtained yourself, or
    /// a newer one (interactive terminal, passphrase). heim never downloads it.
    SigstoreRoot {
        file: PathBuf,
        /// Refuse to verify with this root after this many days.
        #[arg(long, default_value_t = DEFAULT_ROOT_MAX_AGE_DAYS)]
        max_age_days: u32,
    },
}

/// Where `verify` and `audit` take their trust from. By default the local
/// trust store; with `--bundle`, an exported bundle that needs no private key,
/// no home folder and no local store (CI).
#[derive(clap::Args, Clone)]
pub struct TrustSource {
    /// Verify against an exported trust bundle (a folder holding `trust/`)
    /// instead of the local trust store.
    #[arg(long, requires = "pin")]
    pub bundle: Option<PathBuf>,
    /// The key id (`sha256:...`) the bundle must be signed by. Keep it where
    /// whoever can change the bundle cannot change it too.
    #[arg(long, requires = "bundle")]
    pub pin: Option<String>,
    /// Refuse a bundle older than this sequence number (rollback protection).
    #[arg(long, requires = "bundle")]
    pub min_sequence: Option<u64>,
}

#[derive(Subcommand)]
pub enum BundleAction {
    /// Write the public half of the trust store (keys, revocations, signed
    /// manifest) to `<DIR>/trust/`. Needs no passphrase and exports no secret.
    Export { dir: PathBuf },
    /// Show the key id and sequence of a bundle (after checking its manifest),
    /// to copy into `--pin` and `--min-sequence`.
    Info { dir: PathBuf },
}

#[derive(Subcommand)]
pub enum StoreAction {
    /// Sign the current contents of the trust store (public.key, authorities/,
    /// revocations.json). Run it after a deliberate manual change, and once to
    /// migrate a store created before manifests existed. Needs the passphrase.
    Seal,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum AskArg {
    Claude,
    Codex,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    /// Heimdall's own `.sig` files.
    Native,
    /// OpenSSF Model Signing bundles.
    Oms,
    /// Sigstore bundles over one file.
    Sigstore,
}

impl FormatArg {
    fn external(self) -> Option<ExternalFormat> {
        match self {
            FormatArg::Native => None,
            FormatArg::Oms => Some(ExternalFormat::Oms),
            FormatArg::Sigstore => Some(ExternalFormat::Sigstore),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ScopeArg {
    Path,
    Name,
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Config("system clock is before 1970".into()))
}

/// Runs the CLI and returns the process exit code. Any failure is reported and
/// mapped to 1; no failure path can yield a TRUSTED result.
pub fn run(cli: Cli) -> u8 {
    let json = cli.json;
    // An agent lets the action pass on any other code.
    let failed = match cli.command {
        Command::Changes { block: true, .. } => 2,
        _ => 1,
    };
    // With a bundle nothing local is needed: no home folder, no store.
    let result = match standalone(&cli.command, json) {
        Some(result) => result,
        None => {
            Paths::from_env().and_then(|paths| execute(cli.command, TrustStore::new(paths), json))
        }
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            if json {
                println!("{}", json!({ "error": e.to_string() }));
            } else {
                eprintln!("error: {e}");
            }
            failed
        }
    }
}

/// The commands that run from a bundle alone, or `None` if this one needs the
/// local store.
fn standalone(command: &Command, json: bool) -> Option<Result<u8>> {
    match command {
        Command::Verify {
            file,
            format,
            signature,
            trust,
        } if trust.bundle.is_some() => Some(cmd_verify(
            &Trust::Bundle(trust),
            file,
            *format,
            signature.as_deref(),
            json,
        )),
        Command::Audit {
            path,
            format,
            trust,
        } if trust.bundle.is_some() => Some(cmd_audit(&Trust::Bundle(trust), path, format, json)),
        Command::Bundle {
            action: BundleAction::Info { dir },
        } => Some(cmd_bundle_info(dir, json)),
        _ => None,
    }
}

/// Where a verification takes its trust from.
enum Trust<'a> {
    Store(&'a TrustStore),
    Bundle(&'a TrustSource),
}

impl Trust<'_> {
    fn bundle(source: &TrustSource) -> Result<(&Path, &str, Option<u64>)> {
        match (&source.bundle, &source.pin) {
            (Some(dir), Some(pin)) => Ok((dir, pin, source.min_sequence)),
            _ => Err(Error::Refused("--bundle needs --pin".into())),
        }
    }

    fn native(&self) -> Result<Verifier> {
        match self {
            Trust::Store(store) => Verifier::from_store(store, now()?),
            Trust::Bundle(source) => {
                let (dir, pin, min) = Self::bundle(source)?;
                let (authorities, revocations, _) = TrustStore::open_bundle(dir, pin, min)?;
                Ok(Verifier::new(authorities, revocations, now()?))
            }
        }
    }

    fn external(&self) -> Result<ExternalVerifier> {
        let external = match self {
            Trust::Store(store) => store.load_external()?,
            Trust::Bundle(source) => {
                let (dir, pin, min) = Self::bundle(source)?;
                TrustStore::open_bundle_external(dir, pin, min)?
            }
        };
        Ok(ExternalVerifier::new(external, now()?))
    }
}

fn execute(command: Command, store: TrustStore, json: bool) -> Result<u8> {
    match command {
        Command::Init { passphrase_stdin } => cmd_init(&store, passphrase_stdin, json),
        Command::Key { action } => cmd_key(&store, action, json),
        Command::Store { action } => cmd_store(&store, action, json),
        Command::Setup { agent, plan } => cmd_setup(&store, &agent, plan, json),
        Command::Install {
            agent,
            project: Some(dir),
            ..
        } => cmd_project(&dir, agent.as_deref(), true, json),
        Command::Install {
            agent,
            file,
            name,
            skill_dir,
            project: None,
        } => cmd_install(&store, agent, file, name, skill_dir, json),
        Command::Sign {
            files,
            scope,
            expires_in_days,
            no_expiry,
            cover_referenced,
        } => cmd_sign(
            &store,
            &files,
            scope,
            expires_in_days,
            no_expiry,
            cover_referenced,
            json,
        ),
        Command::Verify {
            file,
            format,
            signature,
            ..
        } => cmd_verify(
            &Trust::Store(&store),
            &file,
            format,
            signature.as_deref(),
            json,
        ),
        Command::Audit { path, format, .. } => {
            cmd_audit(&Trust::Store(&store), &path, &format, json)
        }
        Command::Bundle { action } => match action {
            BundleAction::Export { dir } => cmd_bundle_export(&store, &dir, json),
            BundleAction::Info { dir } => cmd_bundle_info(&dir, json),
        },
        Command::Review { file } => cmd_review(&store, &file, json),
        Command::Scan {
            path,
            global,
            root,
            all,
            ask,
            answer_in,
            timeout_secs,
        } => {
            let ask = ask.map(|a| (a, answer_in, timeout_secs));
            check_ask(ask.as_ref(), json)?;
            if global {
                cmd_scan_global(&store, &root, all, json, ask)
            } else {
                let path = path.unwrap_or_else(|| PathBuf::from("."));
                cmd_scan(&store, &path, all, json, ask)
            }
        }
        Command::Approve {
            no_hook,
            block,
            no_block,
        } => {
            if let Some(agents) = no_block {
                return approve::unblock(&store, &agents, json);
            }
            approve::approve(&store, no_hook, block.as_deref(), json)
        }
        Command::Changes { block: true, .. } => {
            Ok(approve::with_stdin_read(|| approve::block(&store)))
        }
        Command::Changes { hook: true, .. } => {
            approve::with_stdin_read(|| approve::changes(&store, true, json))
        }
        Command::Changes { diff: true, .. } => approve::diff(&store),
        Command::Changes { .. } => approve::changes(&store, false, json),
        Command::Status => cmd_status(&store, json),
        Command::Config => settings::config(&store, json),
        Command::Revoke { file, key } => match (file, key) {
            (Some(file), None) => cmd_revoke(&store, &file, json),
            (None, Some(key)) => cmd_revoke_key(&store, &key, json),
            _ => Err(Error::Refused(
                "give either a file or --key <KEY_ID>, not both".into(),
            )),
        },
        Command::Anchor => cmd_anchor(&store, json),
        Command::Authority { action } => cmd_authority(&store, action, json),
        Command::Publisher { action } => cmd_publisher(&store, action, json),
        Command::Search { text, catalog } => {
            skills::search(&store, text.as_deref(), catalog.as_deref(), json)
        }
        Command::Add {
            skills,
            agent,
            dir,
            catalog,
            plan,
        } => {
            let to = match &dir {
                Some(dir) => skills::Destination::Folder(dir),
                None => skills::Destination::Agents(&agent),
            };
            skills::add(&store, &skills, to, catalog.as_deref(), plan, json)
        }
        Command::Update { skills, plan } => skills::update(&store, &skills, plan, json),
        Command::Remove { skill } => skills::remove(&store, &skill, json),
        Command::List => skills::list(&store, json),
        Command::Uninstall {
            agent,
            project: Some(dir),
            ..
        } => cmd_project(&dir, Some(&agent), false, json),
        Command::Uninstall { agent, purge, .. } => cmd_uninstall(&store, agent, purge, json),
    }
}

fn require_init(store: &TrustStore) -> Result<()> {
    if store.is_initialized() {
        Ok(())
    } else {
        Err(Error::NotInitialized)
    }
}

/// Before asking for anything: the store must match its manifest and be
/// accepted by the anchor.
fn verified_store(store: &TrustStore) -> Result<Manifest> {
    let manifest = store.integrity()?;
    store.check_anchor(&manifest)?;
    Ok(manifest)
}

/// After a change that sealed the store again.
fn anchor_reminder(store: &TrustStore) {
    if let AnchorStatus::Active { behind_by: 1.., .. } = store.anchor_status() {
        eprintln!(
            "note: the anchor still allows the previous version of the trust store. Run `heim anchor` to raise it, or a rollback to that version will not be noticed."
        );
    }
}

/// Shows where this store stands against the root anchor and what the operator
/// would run to create or raise it. Read only.
fn cmd_anchor(store: &TrustStore, json: bool) -> Result<u8> {
    require_init(store)?;
    let Some(source) = store.paths.anchor.clone() else {
        return Err(Error::Refused("these paths have no anchor".into()));
    };
    // Never propose anchoring a store that does not verify by itself.
    let manifest = store.integrity()?;
    let (key_id, sequence) = (manifest.authority, manifest.sequence);
    let fresh = || Anchor::default().with(&key_id, sequence);

    let (state, problem, proposed, caution): (_, Option<String>, Option<Anchor>, Option<&str>) =
        match source.load() {
            Ok(None) => ("none", None, Some(fresh()), None),
            Err(e) => (
                "failed",
                Some(e.to_string()),
                Some(fresh()),
                Some(
                    "The commands replace the file, so entries of other users in it are lost. Run them only if the key id below is yours.",
                ),
            ),
            Ok(Some(anchor)) => {
                let problem = anchor
                    .check(&key_id, sequence)
                    .err()
                    .map(|why| Error::Anchor(why).to_string());
                match anchor.entry(&key_id).map(|e| e.min_sequence) {
                    None => (
                        "failed",
                        problem,
                        Some(anchor.with(&key_id, sequence)),
                        Some(
                            "Run the commands only if you expect this: a key you just created, or another user of this machine. If not, your trust store may have been replaced.",
                        ),
                    ),
                    Some(min) if sequence < min => (
                        "failed",
                        problem,
                        None,
                        Some(
                            "No command is offered: lowering min_sequence is how a rollback would be accepted. Investigate; if it is what you want, edit the file yourself.",
                        ),
                    ),
                    Some(min) if sequence > min => {
                        ("behind", None, Some(anchor.with(&key_id, sequence)), None)
                    }
                    Some(_) => ("ok", None, None, None),
                }
            }
        };
    let commands = proposed.map(|a| source.commands(&a));
    // The anchor protects nothing if the program that reads it can be swapped.
    let binary_warning = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|exe| platform::check_protected(&exe, &source.guard))
        .err()
        .map(|why| {
            format!(
                "heim itself can be replaced without administrator rights ({why}). Whoever replaces it skips the anchor: install it in a folder only an administrator can write."
            )
        });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "state": state,
                "path": source.path,
                "key_id": key_id,
                "sequence": sequence,
                "problem": problem,
                "caution": caution,
                "commands": commands,
                "binary_warning": binary_warning,
                "who_applies": "the user, in their own terminal, with administrator rights",
            }))
            .map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        println!("Anchor : {}", source.path.display());
        println!(
            "State  : {}",
            match state {
                "none" =>
                    "none. A replaced authority or a rolled-back trust store is not detected.",
                "ok" => "ok. It matches this trust store.",
                "behind" => "behind. A rollback to a version it still allows would not be noticed.",
                _ => "FAILED. No document is TRUSTED until this is resolved.",
            }
        );
        if let Some(p) = &problem {
            println!("Problem: {p}");
        }
        println!("Store  : {key_id}, sequence {sequence}");
        if let Some(text) = caution {
            println!("\n{text}");
        }
        if let Some(text) = &commands {
            println!(
                "\nTo {} it, run this yourself (heim does not elevate):\n\n{text}\nThen run `heim anchor` again to check. It needs `sudo` or an administrator that asks before acting: if your user gets those rights silently, a script gets them too.",
                if state == "none" { "create" } else { "update" }
            );
        }
        if let Some(text) = &binary_warning {
            println!("\nWarning: {text}");
        }
    }
    Ok(if state == "failed" { 1 } else { 0 })
}

/// Best effort: a failing audit log must not undo an operation already done,
/// but the operator is told.
fn log_event(store: &TrustStore, event: &str, details: Value) {
    if !store.is_initialized() {
        return;
    }
    let outcome = now().and_then(|ts| EventLog::new(&store.paths).record(event, details, ts));
    if let Err(e) = outcome {
        eprintln!("warning: could not write audit log: {e}");
    }
}

/// Signing and revoking are human decisions: they need a real terminal, so an
/// agent running with piped stdio cannot use the key.
fn confirm(summary: &str) -> Result<bool> {
    Ok(matches!(
        prompt(summary, "Proceed? [y/N] ")?
            .to_ascii_lowercase()
            .as_str(),
        "y" | "yes"
    ))
}

/// Shows `summary`, asks `question` on the terminal, returns the trimmed answer.
fn prompt(summary: &str, question: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(Error::Refused(
            "this operation requires an interactive terminal; it is reserved for the human operator".into(),
        ));
    }
    eprint!("{summary}\n{question}");
    std::io::stderr()
        .flush()
        .map_err(|e| Error::io(Path::new("stderr"), e))?;
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| Error::io(Path::new("stdin"), e))?;
    Ok(answer.trim().to_owned())
}

fn require_terminal() -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(Error::Refused(
            "this operation requires an interactive terminal; it is reserved for the human operator".into(),
        ));
    }
    Ok(())
}

/// Reads a passphrase from the controlling terminal (never from stdin).
fn ask_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    require_terminal()?;
    let text =
        rpassword::prompt_password(prompt).map_err(|e| Error::io(Path::new("terminal"), e))?;
    Ok(Zeroizing::new(text))
}

/// Asks twice and enforces the minimum length.
fn ask_new_passphrase() -> Result<Zeroizing<String>> {
    let first = ask_passphrase("New passphrase: ")?;
    check_passphrase(first.as_bytes())?;
    let second = ask_passphrase("Repeat passphrase: ")?;
    if *first != *second {
        return Err(Error::Refused(
            "the passphrases do not match; nothing was changed".into(),
        ));
    }
    Ok(first)
}

fn unlock(store: &TrustStore) -> Result<ed25519_dalek::SigningKey> {
    // Fail early (before prompting) when the key cannot be used at all.
    if store.key_format()? == Format::Legacy {
        return Err(Error::Refused(
            "the private key is stored unencrypted; run `heim key protect` to set a passphrase"
                .into(),
        ));
    }
    let pass = ask_passphrase("Passphrase: ")?;
    store.load_signing_key(pass.as_bytes())
}

fn cmd_init(store: &TrustStore, passphrase_stdin: bool, json: bool) -> Result<u8> {
    let pass = if passphrase_stdin {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| Error::io(Path::new("stdin"), e))?;
        Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_owned())
    } else {
        ask_new_passphrase()?
    };
    let key_id = store.init(pass.as_bytes(), KdfParams::STRONG)?;
    log_event(store, "init", json!({ "key_id": key_id }));
    if json {
        println!(
            "{}",
            json!({ "key_id": key_id, "config_dir": store.paths.config_dir, "private_key": store.paths.private_key() })
        );
    } else {
        println!("Initialized Heimdall authority {key_id}");
        println!("  public config : {}", store.paths.config_dir.display());
        println!(
            "  private key   : {} (mode 0600, passphrase-protected)",
            store.paths.private_key().display()
        );
        println!("Next: run `heim setup` to install it for your agents.");
    }
    Ok(0)
}

struct SignOptions {
    kind: ScopeKind,
    days: Option<u64>,
    from_config: bool,
    cover_referenced: bool,
}

/// The plan for one document and the text the operator reviews before
/// anything is signed.
fn plan_for(file: &Path, opts: &SignOptions) -> Result<(SignPlan, String)> {
    let mut plan = SignPlan::new(file, opts.kind, opts.days, now()?)?;
    // What the document points to, shown before anything is signed.
    let text =
        String::from_utf8_lossy(&std::fs::read(file).map_err(|e| Error::io(file, e))?).into_owned();
    let doc_dir = match plan.document.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    let refs = references::references_of(&text, &doc_dir);
    let coverable: Vec<String> = refs
        .iter()
        .filter(|r| matches!(r.status, RefStatus::Found { .. }))
        .map(|r| r.path.clone())
        .collect();
    if opts.cover_referenced {
        plan = plan.with_covered_files(&coverable)?;
    }
    let mut expiry = plan
        .expires_at
        .map_or("never".to_owned(), |t| format!("unix {t}"));
    if opts.from_config {
        expiry.push_str(" (default_expiry_days from config.toml)");
    }
    let mut summary = format!(
        "  file   : {}\n  digest : sha256:{}\n  scope  : {}\n  expires: {expiry}",
        plan.document.display(),
        plan.digest,
        plan.scope.render(),
    );
    if !refs.is_empty() {
        summary.push_str("\n  refers to:");
        for r in &refs {
            let covered = plan.covers.iter().any(|c| c.path == r.path);
            let note = match (&r.status, covered) {
                (_, true) => "COVERED by this signature".to_owned(),
                (RefStatus::Found { sha256, .. }, false) => {
                    format!("NOT covered (sha256:{})", &sha256[..16])
                }
                (RefStatus::Missing, _) => "not found, NOT covered".to_owned(),
                _ => "cannot be covered".to_owned(),
            };
            summary.push_str(&format!("\n    - {} : {note}", r.path));
        }
        if !opts.cover_referenced && !coverable.is_empty() {
            summary.push_str(
                "\n  Changing an uncovered file later does not invalidate this signature. Use --cover-referenced to bind them.",
            );
        }
    }
    Ok((plan, summary))
}

/// Signs one or more documents with a single confirmation and a single
/// passphrase: the operator sees every document before anything is signed.
fn cmd_sign(
    store: &TrustStore,
    files: &[PathBuf],
    scope: ScopeArg,
    days: Option<u64>,
    no_expiry: bool,
    cover_referenced: bool,
    json: bool,
) -> Result<u8> {
    require_init(store)?;
    if let AnchorStatus::Failed(why) = store.anchor_status() {
        eprintln!(
            "warning: {why}\nwarning: what you sign now will not verify until this is resolved"
        );
    }
    let config = store.load_config()?;
    let opts = SignOptions {
        kind: match scope {
            ScopeArg::Path => ScopeKind::Path,
            ScopeArg::Name => ScopeKind::Name,
        },
        from_config: days.is_none() && !no_expiry && config.default_expiry_days.is_some(),
        days: if no_expiry {
            None
        } else {
            days.or(config.default_expiry_days)
        },
        cover_referenced,
    };
    let mut plans = Vec::new();
    let mut summary = if files.len() == 1 {
        "You are about to authorize this document as a source of agent instructions:".to_owned()
    } else {
        format!(
            "You are about to authorize these {} documents as sources of agent instructions:",
            files.len()
        )
    };
    for file in files {
        let (plan, text) = plan_for(file, &opts)?;
        summary.push_str(&format!("\n{text}"));
        if files.len() > 1 {
            summary.push('\n');
        }
        plans.push(plan);
    }
    if !confirm(&summary)? {
        return Err(Error::Refused("signing cancelled".into()));
    }
    let key = unlock(store)?;
    let mut signed = Vec::new();
    for plan in &plans {
        let sig = plan.sign(&key);
        plan.write(&sig)?;
        log_event(
            store,
            "sign",
            json!({ "path": plan.document, "digest": format!("sha256:{}", plan.digest), "scope": plan.scope.render(), "key_id": sig.key_id, "expires_at": plan.expires_at }),
        );
        signed.push(json!({ "signature_file": plan.sig_path, "digest": format!("sha256:{}", plan.digest), "key_id": sig.key_id }));
        if !json {
            println!(
                "Signed {} -> {}",
                plan.document.display(),
                plan.sig_path.display()
            );
        }
    }
    if json {
        if signed.len() == 1 {
            println!("{}", signed[0]);
        } else {
            println!("{}", json!({ "signed": signed }));
        }
    }
    Ok(0)
}

fn print_report(report: &Report) {
    println!("{:<15} {}", report.state.as_str(), report.path);
    println!("  {}", report.detail);
}

fn cmd_verify(
    trust: &Trust<'_>,
    file: &Path,
    format: Option<FormatArg>,
    signature: Option<&Path>,
    json: bool,
) -> Result<u8> {
    let installed = match (trust, format, signature) {
        (Trust::Store(store), None, None) => skills::verify_installed(trust, store, file)?,
        _ => None,
    };
    let report = match format.and_then(FormatArg::external) {
        Some(format) => {
            format.require()?;
            trust.external()?.verify(file, format, signature)
        }
        None if signature.is_some() => {
            return Err(Error::Refused(
                "--signature is for --format oms or sigstore; a native signature is always <document>.sig"
                    .into(),
            ));
        }
        None => match installed {
            Some(report) => report,
            None => trust.native()?.verify(file),
        },
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        print_report(&report);
    }
    Ok(report.state.exit_code())
}

fn cmd_audit(trust: &Trust<'_>, root: &Path, formats: &[FormatArg], json: bool) -> Result<u8> {
    let native = formats
        .contains(&FormatArg::Native)
        .then(|| trust.native())
        .transpose()?;
    let others: Vec<ExternalFormat> = formats.iter().filter_map(|f| f.external()).collect();
    let installed = match trust {
        Trust::Store(store) => Some(skills::InstalledDirs::load(store)),
        Trust::Bundle(_) => None,
    };
    let folders: &[PathBuf] = installed.as_ref().map_or(&[], |i| &i.publishers);
    let mut audit = match &native {
        Some(verifier) if others.is_empty() && folders.is_empty() => {
            AuditReport::run(root, verifier)?
        }
        _ => trust
            .external()?
            .audit(root, native.as_ref(), &others, folders)?,
    };
    // Documents that the operator's signature on an installed skill covers.
    if let (Some(verifier), Some(installed)) = (&native, &installed) {
        for r in &mut audit.results {
            let path = PathBuf::from(&r.path);
            if r.state == TrustState::Unsigned
                && let Some(skills::Place::Own(dir, real)) = installed.find(&path)
            {
                *r = skills::verify_own(verifier, &path, &dir, &real);
            }
        }
    }
    let trusted = audit.count(TrustState::Trusted);
    // The local store's audit log records the run; a bundle has none.
    if let Trust::Store(store) = trust {
        log_event(
            store,
            "audit",
            json!({ "root": audit.root, "documents": audit.results.len(), "trusted": trusted }),
        );
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&audit).map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        for r in &audit.results {
            print_report(r);
        }
        println!(
            "{} document(s) found, {trusted} trusted",
            audit.results.len()
        );
    }
    Ok(audit.exit_code())
}

fn cmd_bundle_export(store: &TrustStore, dir: &Path, json: bool) -> Result<u8> {
    require_init(store)?;
    let info = store.export_bundle(dir)?;
    if json {
        println!(
            "{}",
            json!({ "dir": dir.join("trust"), "key_id": info.key_id, "sequence": info.sequence,
                    "authorities": info.authorities })
        );
    } else {
        println!("Bundle written to {}", dir.join("trust").display());
        print_bundle_info(&info);
        println!(
            "\nIn CI run:\n  heim audit . --bundle {} --pin {} --min-sequence {}\nKeep the pin where a pull request cannot change it (a repository variable, not a file the change can edit).\nExport again after every revocation or authority change, and raise --min-sequence.",
            dir.display(),
            info.key_id,
            info.sequence
        );
    }
    Ok(0)
}

fn print_bundle_info(info: &crate::trust_store::BundleInfo) {
    println!("  signed by  : {}", info.key_id);
    println!("  sequence   : {}", info.sequence);
    println!("  authorities: {} besides the signer", info.authorities);
    if info.publishers > 0 {
        println!("  publishers : {}", info.publishers);
    }
}

fn cmd_bundle_info(dir: &Path, json: bool) -> Result<u8> {
    let info = TrustStore::describe_bundle(dir)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        println!("Bundle {} (manifest checked, not pinned)", dir.display());
        print_bundle_info(&info);
    }
    Ok(0)
}

fn adapter_state(agent: &Agent) -> (PathBuf, &'static str) {
    let target = agent.target.clone();
    let state = match policy::state_of(&target) {
        Ok(BlockState::Current) => "installed",
        Ok(BlockState::Outdated) => "outdated",
        Ok(BlockState::Absent) => "absent",
        Err(_) => "error",
    };
    (target, state)
}

fn cmd_status(store: &TrustStore, json: bool) -> Result<u8> {
    let initialized = store.is_initialized();
    let key_id = if initialized {
        store.load_public().ok().map(|k| crypto::key_id(&k))
    } else {
        None
    };
    let authorities = if initialized {
        store.load_authorities().map(|a| a.len()).ok()
    } else {
        None
    };
    let revocations = if initialized {
        store.load_revocations().ok()
    } else {
        None
    };
    let config = if initialized {
        Some(store.load_config())
    } else {
        None
    };
    let config_error = config
        .as_ref()
        .and_then(|c| c.as_ref().err())
        .map(|e| e.to_string());
    let mode = config
        .as_ref()
        .and_then(|c| c.as_ref().ok())
        .map(|c| c.mode.clone());
    let (integrity, integrity_ok) = if initialized {
        let (text, ok) = store_integrity_line(store);
        (Some(text), Some(ok))
    } else {
        (None, None)
    };
    let agents: Vec<Value> = adapters::resolve(&store.paths)
        .iter()
        .map(|a| {
            let (target, state) = adapter_state(a);
            let (skill_state, skill_trust) = match &a.skill {
                None => ("none", "n/a".to_owned()),
                Some(skill_path) => {
                    let st = match skill::state_of(skill_path) {
                        Ok(SkillState::Current) => "installed",
                        Ok(SkillState::Outdated) => "outdated",
                        Ok(SkillState::Foreign) => "foreign",
                        Ok(SkillState::Absent) => "absent",
                        Err(_) => "error",
                    };
                    let trust = if st == "installed" || st == "outdated" {
                        trust_state_of(store, skill_path)
                    } else {
                        "n/a".to_owned()
                    };
                    (st, trust)
                }
            };
            json!({ "agent": a.name, "detected": a.detected(), "source": a.source, "target": target, "policy": state, "skill": skill_state, "skill_trust": skill_trust, "legacy": has_legacy(a), "on_change": approve::hook_state(store, &a.name), "hook_trusted": approve::hook_trusted(store, &a.name) })
        })
        .collect();
    let anchor = if initialized {
        store.anchor_status()
    } else {
        AnchorStatus::Absent
    };
    let anchor_failed = matches!(anchor, AnchorStatus::Failed(_));
    // One summary an agent (or a script) can read: fixed sentences only.
    let (health, problems) = {
        let mut broken: Vec<&str> = Vec::new();
        let mut degraded: Vec<String> = Vec::new();
        if !initialized {
            broken.push("Heimdall is not initialized");
        } else {
            if integrity_ok != Some(true) {
                broken.push(
                    "the trust store is not sealed or does not match its signed manifest; no document can be TRUSTED",
                );
            }
            if anchor_failed {
                broken.push("the anchor check failed; no document can be TRUSTED");
            }
            if matches!(anchor, AnchorStatus::Active { behind_by: 1.., .. }) {
                degraded.push("the anchor is behind the trust store".to_owned());
            }
            if config_error.is_some() {
                broken.push("config.toml is invalid");
            }
            let own_revoked = match (&key_id, &revocations) {
                (Some(id), Some(r)) => r.key_revoked(id),
                _ => false,
            };
            if own_revoked {
                broken.push("the local authority is revoked");
            }
            if key_protection(store).starts_with("PLAINTEXT") {
                degraded.push("the private key is stored unencrypted".to_owned());
            }
            for a in &agents {
                let name = a["agent"].as_str().unwrap_or("?");
                if a["legacy"].as_bool() == Some(true) {
                    degraded.push(format!(
                        "{name}: the policy or skill of the old name (MDTrust) is still installed"
                    ));
                }
                if matches!(a["policy"].as_str(), Some("outdated" | "error")) {
                    degraded.push(format!(
                        "{name}: the installed policy is outdated or unreadable"
                    ));
                }
                if matches!(a["skill"].as_str(), Some("outdated" | "foreign" | "error")) {
                    degraded.push(format!(
                        "{name}: the heimdall skill is outdated, foreign or unreadable"
                    ));
                }
                if matches!(a["skill"].as_str(), Some("installed" | "outdated"))
                    && a["skill_trust"].as_str() != Some("TRUSTED")
                {
                    degraded.push(format!("{name}: the heimdall skill is not TRUSTED"));
                }
            }
        }
        let health = if !broken.is_empty() {
            "broken"
        } else if !degraded.is_empty() {
            "degraded"
        } else {
            "ok"
        };
        let mut problems: Vec<String> = broken.iter().map(|s| (*s).to_owned()).collect();
        problems.extend(degraded);
        (health, problems)
    };
    // What to do about it. Everything that changes keys or trust is the human's
    // to run, in a terminal; `who` says so, so an agent can relay it faithfully.
    let next_steps: Vec<Value> = {
        const WHO: &str = "the user, in their own terminal";
        let mut steps: Vec<Value> = Vec::new();
        let mut add = |command: &str, why: String, required: bool| {
            steps.push(json!({ "command": command, "why": why, "who": WHO, "required": required }));
        };
        if !initialized {
            add(
                "heim setup",
                "Heimdall is not set up yet: this creates the signing key and protects the agents"
                    .into(),
                true,
            );
        } else {
            let unsealed = !store.paths.manifest().exists();
            let setup_fixes = unsealed
                || agents.iter().any(|a| a["legacy"].as_bool() == Some(true))
                || key_protection(store).starts_with("PLAINTEXT")
                || agents.iter().any(|a| {
                    matches!(a["policy"].as_str(), Some("outdated"))
                        || matches!(a["skill"].as_str(), Some("outdated"))
                        // With a failed anchor nothing is TRUSTED, and signing
                        // again would not change that.
                        || (!anchor_failed
                            && matches!(a["skill"].as_str(), Some("installed" | "outdated"))
                            && a["skill_trust"].as_str() != Some("TRUSTED"))
                });
            if setup_fixes {
                add(
                    "heim setup",
                    "finishes what is missing (key protection, sealing, policy and skill, signatures); safe to run again".into(),
                    true,
                );
            }
            if integrity_ok == Some(false) && !unsealed {
                add(
                    "heim store seal",
                    "the trust store changed since it was sealed: if you did that yourself, seal it again; if not, investigate first".into(),
                    true,
                );
            }
            match &anchor {
                AnchorStatus::Failed(_) => add(
                    "heim anchor",
                    "shows what the anchor rejects; investigate before changing it".into(),
                    true,
                ),
                AnchorStatus::Active { behind_by: 1.., .. } => add(
                    "heim anchor",
                    "shows how to raise the anchor to the current trust store".into(),
                    false,
                ),
                _ => {}
            }
            if config_error.is_some() {
                add(
                    "edit config.toml",
                    "the configuration file is invalid and blocks signing and installing".into(),
                    true,
                );
            }
            let unprotected: Vec<&str> = agents
                .iter()
                .filter(|a| {
                    a["detected"].as_bool() == Some(true) && a["policy"].as_str() == Some("absent")
                })
                .filter_map(|a| a["agent"].as_str())
                .collect();
            if !unprotected.is_empty() && !setup_fixes {
                add(
                    "heim setup",
                    format!(
                        "found on this machine without the Heimdall policy: {}",
                        unprotected.join(", ")
                    ),
                    false,
                );
            }
        }
        steps
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "health": health,
                "problems": problems,
                "next_steps": next_steps,
                "initialized": initialized,
                "key_id": key_id,
                "private_key": if initialized { Some(key_protection(store)) } else { None },
                "store_integrity": integrity,
                "store_integrity_ok": integrity_ok,
                "authorities": authorities,
                "anchor": match &anchor {
                    AnchorStatus::Absent => json!({ "mode": "none" }),
                    AnchorStatus::Active { min_sequence, behind_by } => json!({ "mode": "active", "min_sequence": min_sequence, "behind_by": behind_by }),
                    AnchorStatus::Failed(why) => json!({ "mode": "failed", "problem": why }),
                },
                "revoked_keys": revocations.as_ref().map(|r| r.keys.len()),
                "revoked_documents": revocations.as_ref().map(|r| r.documents.len()),
                "mode": mode,
                "config_ok": config_error.is_none(),
                "config_error": config_error,
                "agents": agents,
            }))
            .map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        println!(
            "Initialized : {}",
            if initialized {
                "yes"
            } else {
                "no (run `heim setup`)"
            }
        );
        println!("Health      : {health}");
        for p in &problems {
            println!("  problem   : {p}");
        }
        for s in &next_steps {
            println!(
                "  {}: {}   ({})",
                if s["required"] == true {
                    "to fix   "
                } else {
                    "suggested"
                },
                s["command"].as_str().unwrap_or(""),
                s["why"].as_str().unwrap_or("")
            );
        }
        if let Some(id) = &key_id {
            println!("Authority   : {id}");
            println!("Private key : {}", key_protection(store));
        }
        if let Some(text) = &integrity {
            println!("Trust store : {text}");
        }
        if let Some(n) = authorities {
            println!("Authorities : {n}");
        }
        if initialized {
            println!(
                "Anchor      : {}",
                match &anchor {
                    AnchorStatus::Absent =>
                        "none (without root): a replaced authority or a rolled-back store is not detected; see `heim anchor`".to_owned(),
                    AnchorStatus::Active {
                        min_sequence: Some(min),
                        ..
                    } => format!("active (with root), min_sequence {min}"),
                    AnchorStatus::Active { .. } => "active (with root)".to_owned(),
                    AnchorStatus::Failed(why) => format!("FAILED: {why}"),
                }
            );
        }
        if let Some(r) = &revocations {
            println!(
                "Revocations : {} key(s), {} document(s)",
                r.keys.len(),
                r.documents.len()
            );
        }
        match (&mode, &config_error) {
            (Some(m), _) => {
                println!("Mode        : {m} (policy relies on the agent's cooperation)")
            }
            (None, Some(e)) => println!("Config      : INVALID: {e}"),
            (None, None) => {}
        }
        for a in &agents {
            let unused = a["policy"].as_str() == Some("absent")
                && a["skill"].as_str() != Some("installed")
                && a["detected"].as_bool() == Some(false);
            if unused {
                println!("{:<12}: not detected", a["agent"].as_str().unwrap_or(""));
                continue;
            }
            println!(
                "{:<12}: policy {} ({}); skill {} [{}]{}",
                a["agent"].as_str().unwrap_or(""),
                a["policy"].as_str().unwrap_or(""),
                a["target"].as_str().unwrap_or(""),
                a["skill"].as_str().unwrap_or(""),
                a["skill_trust"].as_str().unwrap_or(""),
                match (a["on_change"].as_str(), a["hook_trusted"].as_bool()) {
                    (None, _) => String::new(),
                    (Some(s), Some(false)) => format!(
                        "; on a change: NOTHING yet ({s} once you trust it: open Codex and type /hooks)"
                    ),
                    (Some(s), _) => format!("; on a change: {s}"),
                }
            );
        }
    }
    Ok(if initialized { 0 } else { 1 })
}

fn cmd_install(
    store: &TrustStore,
    agent: Option<String>,
    file: Option<PathBuf>,
    name: Option<String>,
    skill_dir: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    require_init(store)?;
    // Refuse to install under a configuration we cannot understand.
    store.load_config()?;
    let selected: Vec<Agent> = match (&agent, &file, &name) {
        (Some(sel), None, _) => adapters::select(&store.paths, sel)?,
        (None, Some(file), Some(name)) => {
            adapters::valid_custom_name(name, &store.paths)?;
            let target = std::path::absolute(file).map_err(|e| Error::io(file, e))?;
            let skills = match skill_dir {
                Some(d) => Some(std::path::absolute(&d).map_err(|e| Error::io(&d, e))?),
                None => None,
            };
            vec![adapters::custom_agent(name, target, skills)]
        }
        _ => {
            return Err(Error::Refused(
                "give --agent <name|auto|all>, or --file <path> with --name".into(),
            ));
        }
    };
    let (results, skills) = install_agents(store, &selected)?;
    if json {
        let items: Vec<Value> = results
            .iter()
            .map(|(a, t, o, so)| json!({ "agent": a.name, "target": t, "outcome": format!("{o:?}").to_lowercase(), "skill": a.skill, "skill_outcome": so.map(|x| format!("{x:?}").to_lowercase()), "source": a.source, "mode": "advisory" }))
            .collect();
        println!("{}", json!({ "installed": items }));
    } else {
        print_install_results(&results);
        // One confirmation and one passphrase for every skill that needs a signature.
        offer_skill_signatures(store, &skills);
        approve::print_next(store, false);
    }
    Ok(0)
}

/// `install --project` and `uninstall --project`. Needs no key.
fn cmd_project(dir: &Path, agent: Option<&str>, install: bool, json: bool) -> Result<u8> {
    let mut done = Vec::new();
    for target in project::select(agent)? {
        let (path, outcome) = match install {
            true => project::install(dir, target)?,
            false => project::uninstall(dir, target)?,
        };
        done.push((target.agent, path, format!("{outcome:?}").to_lowercase()));
    }
    if json {
        let items: Vec<Value> = done
            .iter()
            .map(|(agent, path, outcome)| json!({ "agent": agent, "target": path, "outcome": outcome }))
            .collect();
        println!("{}", json!({ "project": items }));
        return Ok(0);
    }
    for (agent, path, outcome) in &done {
        println!("{agent:<9} {outcome:<13} {}", path.display());
    }
    if install {
        println!(
            "Commit the files. The policy tells the agent to follow only documents that heim calls TRUSTED: whoever works here needs heim and your public key (`heim authority add`), or their agent takes AGENTS.md for information only."
        );
    }
    Ok(0)
}

type InstallRow<'a> = (&'a Agent, PathBuf, Outcome, Option<Outcome>);

/// Writes the policy block (and the skill, where the agent has a folder for
/// it) for every selected agent, and records each adapter. Returns what was
/// done and the skill files that were installed.
fn install_agents<'a>(
    store: &TrustStore,
    selected: &'a [Agent],
) -> Result<(Vec<InstallRow<'a>>, Vec<PathBuf>)> {
    let ts = now()?;
    write_atomic(
        &store.paths.global_policy(),
        policy::managed_block().as_bytes(),
        0o644,
    )?;
    let mut results = Vec::new();
    let mut skills: Vec<PathBuf> = Vec::new();
    for adapter in selected {
        let target = adapter.target.clone();
        let outcome = policy::install(&target)?;
        let record = AdapterRecord {
            agent: adapter.name.clone(),
            target: target.display().to_string(),
            mode: "advisory".into(),
            policy_version: policy::POLICY_VERSION,
            installed_at: ts,
            custom: adapter.source == adapters::Source::Custom,
            skill: adapter
                .skill
                .as_ref()
                .filter(|_| adapter.source == adapters::Source::Custom)
                .map(|p| p.display().to_string()),
        };
        let text = toml::to_string(&record).map_err(|e| Error::Config(e.to_string()))?;
        write_atomic(
            &store
                .paths
                .adapters_dir()
                .join(format!("{}.toml", adapter.name)),
            text.as_bytes(),
            0o644,
        )?;
        let skill_outcome = match &adapter.skill {
            None => None,
            Some(skill_path) => match skill::install(skill_path) {
                Ok(o) => {
                    skills.push(skill_path.clone());
                    Some(o)
                }
                Err(e) => {
                    eprintln!("warning: skill not installed for {}: {e}", adapter.name);
                    None
                }
            },
        };
        log_event(
            store,
            "install",
            json!({ "agent": adapter.name, "target": target, "outcome": format!("{outcome:?}"), "skill": adapter.skill, "skill_outcome": skill_outcome.map(|o| format!("{o:?}")) }),
        );
        results.push((adapter, target, outcome, skill_outcome));
    }
    Ok((results, skills))
}

fn print_install_results(results: &[InstallRow<'_>]) {
    {
        for (a, t, o, so) in results {
            println!(
                "{:<9} {:<10} {}",
                a.name,
                format!("{o:?}").to_lowercase(),
                t.display()
            );
            if let (Some(so), Some(sp)) = (so, &a.skill) {
                println!(
                    "{:<9} {:<10} {}",
                    "",
                    format!("{so:?}").to_lowercase(),
                    sp.display()
                );
            }
            if a.skill.is_none() {
                println!("{:<9} (no skill folder for this agent: policy only)", "");
            }
            if !a.note.is_empty() {
                println!("{:<9} note: {}", "", a.note);
            }
        }
        println!(
            "Mode: advisory. The policy only works if the agent follows it; Heimdall does not block context."
        );
    }
}

/// What `setup` would do on this machine, computed without changing anything.
struct SetupPlan {
    create_key: bool,
    protect_key: bool,
    seal: bool,
    agents: Vec<Agent>,
    /// One human sentence per step that will happen.
    steps: Vec<String>,
    /// Reasons setup refuses to go on; nothing is changed while any exist.
    blockers: Vec<String>,
    /// Skills that will need a signature (so a passphrase).
    to_sign: usize,
    /// Agents that still carry the policy or skill of the old name (MDTrust).
    legacy: Vec<Agent>,
}

impl SetupPlan {
    fn needs_new_passphrase(&self) -> bool {
        self.create_key || self.protect_key
    }
    fn needs_key(&self) -> bool {
        self.seal || self.to_sign > 0
    }
    fn nothing_to_do(&self) -> bool {
        self.steps.is_empty()
    }
}

fn setup_plan(store: &TrustStore, selector: &str) -> Result<SetupPlan> {
    let mut plan = SetupPlan {
        create_key: false,
        protect_key: false,
        seal: false,
        agents: Vec::new(),
        steps: Vec::new(),
        blockers: Vec::new(),
        to_sign: 0,
        legacy: Vec::new(),
    };
    let p = &store.paths;
    let initialized = store.is_initialized();
    if !initialized {
        if p.public_key().exists() || p.private_key().exists() {
            plan.blockers.push(format!(
                "a partial Heimdall store exists ({} / {}). Setup will not guess; look at it, and if it is not worth keeping run `heim uninstall --purge` (irreversible) and then setup again",
                p.config_dir.display(),
                p.data_dir.display()
            ));
        } else {
            plan.create_key = true;
            plan.steps.push(format!(
                "create your signing key (you choose a passphrase; the key stays in {})",
                p.private_key().display()
            ));
            if store.anchor_status() != AnchorStatus::Absent {
                plan.steps.push(
                    "this machine has an anchor and your new key will not be in it: nothing is TRUSTED until you then run `heim anchor` and apply what it shows"
                        .into(),
                );
            }
        }
    } else {
        match store.key_format() {
            Ok(Format::Legacy) => {
                plan.protect_key = true;
                plan.steps.push(
                    "protect your private key, which is stored unencrypted, with a passphrase you choose"
                        .into(),
                );
            }
            Ok(Format::Encrypted) => {}
            _ => plan
                .blockers
                .push("the private key file is unreadable or in an unknown format".into()),
        }
        if let Err(e) = store.load_config() {
            plan.blockers.push(format!("config.toml is invalid: {e}"));
        }
        if !p.manifest().exists() {
            plan.seal = true;
            plan.steps.push(
                "seal the trust store (sign its current contents so later tampering is noticed)"
                    .into(),
            );
        } else if let Err(e) = store.integrity() {
            plan.blockers.push(format!(
                "the trust store does not match its signed manifest ({e}). Setup will not bless it. If you made that change yourself, run `heim store seal`; if not, investigate"
            ));
        }
        if let AnchorStatus::Failed(why) = store.anchor_status() {
            plan.blockers.push(format!("{why}. See `heim anchor`"));
        } else if plan.seal
            && let Err(e) = store.load_public().and_then(|k| store.check_seal(&k))
        {
            plan.blockers.push(e.to_string());
        }
        let own_revoked = match (store.load_public(), store.load_revocations()) {
            (Ok(k), Ok(r)) => r.key_revoked(&crypto::key_id(&k)),
            _ => false,
        };
        if own_revoked {
            plan.blockers
                .push("your signing key has been revoked; it cannot be used again".into());
        }
    }
    match adapters::select(p, selector) {
        Ok(agents) => plan.agents = agents,
        Err(e) => plan.blockers.push(format!(
            "{e}. Name an agent with `heim setup --agent <name>`, or register another with `heim install --file <file> --name <name>`"
        )),
    }
    plan.legacy = adapters::resolve(p)
        .into_iter()
        .filter(has_legacy)
        .collect();
    if !plan.legacy.is_empty() {
        plan.steps.push(format!(
            "remove the old MDTrust policy and skill that the rename left behind, for: {}. The old `mdtrust` command no longer exists, so those instructions point at nothing and only add noise; the rest of each file is kept and a `.heimdall-bak` copy is saved",
            plan.legacy.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    let mut changing: Vec<String> = Vec::new();
    for a in &plan.agents {
        let policy_ok = matches!(policy::state_of(&a.target), Ok(BlockState::Current));
        let skill_ok = match &a.skill {
            None => true,
            Some(s) => matches!(skill::state_of(s), Ok(SkillState::Current)),
        };
        let skill_signed = match &a.skill {
            None => true,
            Some(s) => skill_ok && trust_state_of(store, s) == "TRUSTED",
        };
        if !policy_ok || !skill_ok {
            changing.push(a.name.clone());
        }
        if !skill_signed
            && !matches!(
                a.skill.as_deref().map(skill::state_of),
                Some(Ok(SkillState::Foreign))
            )
        {
            plan.to_sign += 1;
        }
    }
    if !changing.is_empty() {
        plan.steps.push(format!(
            "install the Heimdall policy (and skill) for: {}; each file you already have keeps its content and gets a `{}` copy",
            changing.join(", "),
            ".heimdall-bak"
        ));
    }
    if plan.to_sign > 0 {
        plan.steps.push(format!(
            "sign the {} Heimdall skill file(s), so your agents can tell they are yours",
            plan.to_sign
        ));
    }
    Ok(plan)
}

fn cmd_setup(store: &TrustStore, selector: &str, plan_only: bool, json: bool) -> Result<u8> {
    let plan = setup_plan(store, selector)?;
    if plan_only {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "to_do": plan.steps,
                    "blocked": plan.blockers,
                    "nothing_to_do": plan.nothing_to_do() && plan.blockers.is_empty(),
                    "agents": plan.agents.iter().map(|a| a.name.clone()).collect::<Vec<_>>(),
                    "apply_with": "heim setup",
                    "who_applies": "the user, in their own terminal: it asks for a passphrase and a confirmation that a program may not give",
                }))
                .map_err(|e| Error::Config(e.to_string()))?
            );
        } else {
            print_setup_plan(&plan);
            if !plan.steps.is_empty() && plan.blockers.is_empty() {
                println!(
                    "\nThis was only a plan: nothing changed. To apply it, the user runs `heim setup` in their own terminal."
                );
            }
        }
        return Ok(if plan.blockers.is_empty() { 0 } else { 1 });
    }
    if let Err(e) = require_terminal() {
        let _ = e;
        return Err(Error::Refused(
            "`heim setup` needs your own terminal: it asks for a passphrase and for your confirmation, and a program may not answer either. If you are an AI agent: do not look for another way. Run `heim setup --plan`, show the user the plan, and ask them to run `heim setup` in their terminal and type the passphrase only there, never in this chat.".into(),
        ));
    }
    print_setup_plan(&plan);
    if !plan.blockers.is_empty() {
        return Err(Error::Refused("nothing was changed".into()));
    }
    if plan.nothing_to_do() {
        println!("\nNothing to do.");
        let code = cmd_status(store, false);
        approve::print_next(store, true);
        return code;
    }
    if !confirm(
        "\nThe passphrase protects your signing key: type it only here, never into a chat with an AI.",
    )? {
        return Err(Error::Refused(
            "setup cancelled; nothing was changed".into(),
        ));
    }

    // One passphrase for the whole run, held only in this process.
    let pass: Option<Zeroizing<String>> = if plan.needs_new_passphrase() {
        Some(ask_new_passphrase()?)
    } else if plan.needs_key() {
        let pass = ask_passphrase("Passphrase: ")?;
        // Check it now, before anything is changed.
        store.load_signing_key(pass.as_bytes())?;
        Some(pass)
    } else {
        None
    };
    let result = (|| -> Result<()> {
        if let Some(pass) = &pass {
            if plan.create_key {
                let id = store.init(pass.as_bytes(), KdfParams::STRONG)?;
                log_event(store, "init", json!({ "key_id": id }));
                println!("Signing key created: {id}");
            } else if plan.protect_key {
                let id = store.protect(pass.as_bytes(), KdfParams::STRONG)?;
                log_event(store, "key-protect", json!({ "key_id": id }));
                println!("Private key protected.");
            }
        }
        let key = match &pass {
            Some(p) if plan.needs_key() || plan.create_key => {
                Some(store.load_signing_key(p.as_bytes())?)
            }
            _ => None,
        };
        if plan.seal
            && let Some(key) = &key
        {
            let sequence = store.seal(key)?;
            log_event(store, "store-seal", json!({ "sequence": sequence }));
            println!("Trust store sealed (sequence {sequence}).");
        }
        for a in &plan.legacy {
            remove_legacy_of(a)?;
            println!("old MDTrust policy and skill removed for {}", a.name);
        }
        let (results, skills) = install_agents(store, &plan.agents)?;
        print_install_results(&results);
        let unsigned: Vec<&PathBuf> = skills
            .iter()
            .filter(|s| trust_state_of(store, s) != "TRUSTED")
            .collect();
        if !unsigned.is_empty() {
            let key = match key {
                Some(k) => k,
                None => unlock(store)?,
            };
            for path in unsigned {
                let plan = SignPlan::new(path, ScopeKind::Path, None, now()?)?;
                plan.write(&plan.sign(&key))?;
                log_event(
                    store,
                    "sign",
                    json!({ "path": plan.document, "digest": format!("sha256:{}", plan.digest), "scope": plan.scope.render() }),
                );
                println!("signed  {}", plan.document.display());
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!(
            "\nSetup stopped part-way: {e}\nNothing is left half-written; run `heim setup` again to continue where it stopped."
        );
        return Err(e);
    }
    println!("\nDone. Current state:\n");
    let code = cmd_status(store, false);
    approve::print_next(store, true);
    code
}

/// The agent still holds the policy or the skill written under the old name.
fn has_legacy(a: &Agent) -> bool {
    policy::has_legacy_block(&a.target) || a.skill.as_deref().is_some_and(skill::has_legacy)
}

fn remove_legacy_of(a: &Agent) -> Result<()> {
    policy::remove_legacy_block(&a.target)?;
    if let Some(s) = &a.skill {
        skill::remove_legacy(s)?;
    }
    Ok(())
}

fn print_setup_plan(plan: &SetupPlan) {
    println!("Heimdall setup");
    if plan.agents.is_empty() {
        println!("  agents: none selected");
    } else {
        println!(
            "  agents: {}",
            plan.agents
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if plan.steps.is_empty() && plan.blockers.is_empty() {
        println!("  everything is already set up.");
    }
    for (i, s) in plan.steps.iter().enumerate() {
        println!("  {}. {s}", i + 1);
    }
    for b in &plan.blockers {
        println!("  STOP: {b}");
    }
}

/// Deletes the trust store and the private key. Irreversible: every signature
/// made with this key stops verifying (UNKNOWN_SIGNER) unless the key is backed up.
fn purge(store: &TrustStore) -> Result<()> {
    for dir in [&store.paths.config_dir, &store.paths.data_dir] {
        if dir.file_name().and_then(|n| n.to_str()) != Some("heimdall") {
            return Err(Error::Refused(format!(
                "refusing to delete {}: not an heimdall directory",
                dir.display()
            )));
        }
        match std::fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(dir, e)),
        }
    }
    Ok(())
}

fn cmd_uninstall(store: &TrustStore, agent: String, purge_all: bool, json: bool) -> Result<u8> {
    if purge_all {
        if agent != "all" {
            return Err(Error::Refused(
                "--purge removes the whole trust store and needs --agent all".into(),
            ));
        }
        let summary = format!(
            "This permanently deletes your Heimdall authority:\n  config      : {}\n  private key : {}\nEvery document you signed will stop verifying (UNKNOWN_SIGNER) and cannot be re-validated without this key.\nThe agent policies and skills are removed too. The program stays: remove it the way you installed it (`npm uninstall -g @atcapital/heim`, `cargo uninstall heimdall`).",
            store.paths.config_dir.display(),
            store.paths.data_dir.display()
        );
        if prompt(&summary, "Type `purge` to confirm: ")? != "purge" {
            return Err(Error::Refused(
                "purge cancelled; nothing was changed".into(),
            ));
        }
    }
    let mut results = Vec::new();
    for adapter in adapters::select(&store.paths, &agent)? {
        let target = adapter.target.clone();
        let outcome = policy::uninstall(&target)?;
        // Leftovers of the old name go too, so nothing of ours stays behind.
        remove_legacy_of(&adapter)?;
        let record = store
            .paths
            .adapters_dir()
            .join(format!("{}.toml", adapter.name));
        match std::fs::remove_file(&record) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(&record, e)),
        }
        if let Some(skill_path) = &adapter.skill
            && let Err(e) = skill::uninstall(skill_path)
        {
            eprintln!("warning: {e}");
        }
        if let Err(e) = approve::remove_hook(store, &adapter.name) {
            eprintln!("warning: {e}");
        }
        log_event(
            store,
            "uninstall",
            json!({ "agent": adapter.name, "target": target, "outcome": format!("{outcome:?}") }),
        );
        results.push((adapter.name.clone(), target, outcome));
    }
    if purge_all {
        purge(store)?;
    }
    if json {
        let items: Vec<Value> = results
            .iter()
            .map(|(a, t, o)| json!({ "agent": a, "target": t, "outcome": format!("{o:?}").to_lowercase() }))
            .collect();
        println!("{}", json!({ "uninstalled": items, "purged": purge_all }));
    } else {
        for (a, t, o) in &results {
            let label = if *o == Outcome::Removed {
                "removed"
            } else {
                "not installed"
            };
            println!("{a:<9} {label:<14} {}", t.display());
        }
        if purge_all {
            println!(
                "Trust store and private key deleted. Remove the program the way you installed it (`npm uninstall -g @atcapital/heim`, `cargo uninstall heimdall`)."
            );
        } else {
            approve::print_next(store, false);
        }
    }
    Ok(0)
}

fn cmd_revoke(store: &TrustStore, file: &Path, json: bool) -> Result<u8> {
    require_init(store)?;
    let content = std::fs::read(file).map_err(|e| Error::io(file, e))?;
    let digest = crypto::sha256_hex(&content);
    let canonical = file.canonicalize().map_err(|e| Error::io(file, e))?;
    let summary = format!(
        "You are about to revoke this exact version of a document, in every location:\n  file   : {}\n  digest : sha256:{digest}",
        canonical.display()
    );
    if !confirm(&summary)? {
        return Err(Error::Refused("revocation cancelled".into()));
    }
    // Refuse before asking for the passphrase if the store cannot be built on.
    verified_store(store)?;
    let key = unlock(store)?;
    let added = store.revoke_document(&key, &digest, &canonical.to_string_lossy(), now()?)?;
    anchor_reminder(store);
    log_event(
        store,
        "revoke",
        json!({ "path": canonical, "digest": format!("sha256:{digest}"), "new": added }),
    );
    if json {
        println!(
            "{}",
            json!({ "digest": format!("sha256:{digest}"), "newly_revoked": added })
        );
    } else if added {
        println!("Revoked sha256:{digest}");
    } else {
        println!("Already revoked: sha256:{digest}");
    }
    Ok(0)
}

fn cmd_revoke_key(store: &TrustStore, key_id: &str, json: bool) -> Result<u8> {
    require_init(store)?;
    // Refuse before prompting if the store cannot be built on.
    verified_store(store)?;
    let own = crypto::key_id(&store.load_public()?);
    let mut summary = format!(
        "You are about to revoke an authority. Every document it signed stops being trusted, in every location:\n  key id : {key_id}"
    );
    if key_id == own {
        summary.push_str(
            "\n  THIS IS YOUR OWN AUTHORITY: all documents you signed will become REVOKED.",
        );
    }
    if !confirm(&summary)? {
        return Err(Error::Refused("revocation cancelled".into()));
    }
    let key = unlock(store)?;
    let added = store.revoke_key(&key, key_id, now()?)?;
    anchor_reminder(store);
    log_event(
        store,
        "revoke-key",
        json!({ "key_id": key_id, "new": added }),
    );
    if json {
        println!("{}", json!({ "key_id": key_id, "newly_revoked": added }));
    } else if added {
        println!("Revoked authority {key_id}");
    } else {
        println!("Already revoked: {key_id}");
    }
    Ok(0)
}

fn cmd_authority(store: &TrustStore, action: AuthorityAction, json: bool) -> Result<u8> {
    require_init(store)?;
    match action {
        AuthorityAction::List => {
            let entries = store.list_authorities()?;
            let revocations = store.load_revocations()?;
            let (integrity, ok) = store_integrity_line(store);
            if json {
                let list: Vec<Value> = entries
                    .iter()
                    .map(|a| {
                        json!({
                            "name": a.name,
                            "key_id": a.key_id,
                            "local": a.name.is_none(),
                            "revoked": revocations.key_revoked(&a.key_id),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    json!({ "authorities": list, "store_integrity": integrity, "store_integrity_ok": ok })
                );
            } else {
                for a in &entries {
                    println!(
                        "{}  {}{}",
                        a.key_id,
                        a.name.as_deref().unwrap_or("(local authority)"),
                        if revocations.key_revoked(&a.key_id) {
                            "  REVOKED"
                        } else {
                            ""
                        }
                    );
                }
                println!("Trust store: {integrity}");
            }
            Ok(0)
        }
        AuthorityAction::Add { file, name } => {
            let meta = std::fs::metadata(&file).map_err(|e| Error::io(&file, e))?;
            if !meta.is_file() || meta.len() > 4096 {
                return Err(Error::Refused(format!(
                    "{} is not a public key file",
                    file.display()
                )));
            }
            let text = std::fs::read_to_string(&file).map_err(|e| Error::io(&file, e))?;
            let new_key = crypto::decode_public_key(&text)
                .map_err(|e| Error::Refused(format!("not a valid public key: {e}")))?;
            let name = match name {
                Some(n) => n,
                None => file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("authority")
                    .to_owned(),
            };
            let target = authority_file_name(&name)?;
            verified_store(store)?;
            let summary = format!(
                "You are about to TRUST another authority: every document it signs will verify as TRUSTED on this machine.\n  key id : {}\n  name   : {target}\n  source : {}\nOnly continue if you got this key from its owner through a channel you trust.",
                crypto::key_id(&new_key),
                file.display()
            );
            if !confirm(&summary)? {
                return Err(Error::Refused("nothing was added".into()));
            }
            let key = unlock(store)?;
            let key_id = store.add_authority(&key, &name, &text)?;
            anchor_reminder(store);
            log_event(
                store,
                "authority-add",
                json!({ "key_id": key_id, "name": target }),
            );
            if json {
                println!("{}", json!({ "key_id": key_id, "name": target }));
            } else {
                println!("Now trusting {key_id} as {target}");
            }
            Ok(0)
        }
        AuthorityAction::Remove { selector } => {
            verified_store(store)?;
            let matched: Vec<_> = store
                .list_authorities()?
                .into_iter()
                .filter(|a| {
                    a.name.is_some()
                        && (a.name.as_deref() == authority_file_name(&selector).ok().as_deref()
                            || a.key_id == selector)
                })
                .collect();
            if matched.is_empty() {
                return Err(Error::Refused(format!(
                    "no additional authority matches `{selector}` (the local authority cannot be removed)"
                )));
            }
            let mut summary = "You are about to stop trusting:".to_owned();
            for a in &matched {
                summary.push_str(&format!(
                    "\n  {}  {}",
                    a.key_id,
                    a.name.as_deref().unwrap_or_default()
                ));
            }
            summary.push_str("\nDocuments signed only by it will no longer verify.");
            if !confirm(&summary)? {
                return Err(Error::Refused("nothing was removed".into()));
            }
            let key = unlock(store)?;
            let key_id = store.remove_authority(&key, &selector)?;
            anchor_reminder(store);
            log_event(store, "authority-remove", json!({ "key_id": key_id }));
            if json {
                println!("{}", json!({ "key_id": key_id, "removed": true }));
            } else {
                println!("No longer trusting {key_id}");
            }
            Ok(0)
        }
    }
}

#[cfg(feature = "oms")]
fn publisher_key_id(method: &Method) -> Result<Option<String>> {
    crate::oms::publisher_key_id(method).map_err(Error::Config)
}

#[cfg(not(feature = "oms"))]
fn publisher_key_id(_: &Method) -> Result<Option<String>> {
    Ok(None)
}

/// What the operator should compare before trusting a publisher. Fails if this
/// build cannot use it.
fn describe_method(method: &Method) -> Result<String> {
    match method {
        Method::Sigstore { identity, issuer } => {
            ExternalFormat::Sigstore.require()?;
            Ok(format!("  identity: {identity}\n  issuer  : {issuer}"))
        }
        Method::Key { .. } => {
            ExternalFormat::Oms.require()?;
            let id = publisher_key_id(method)?.unwrap_or_default();
            Ok(format!("  key id  : {id}"))
        }
        #[cfg(feature = "oms")]
        Method::Certificate { ca } => {
            let ca = crate::oms::describe_ca(ca).map_err(Error::Refused)?;
            let expired = if now()? > ca.not_after {
                "\n  THIS CERTIFICATE HAS EXPIRED: nothing signed under it will be TRUSTED."
            } else {
                ""
            };
            Ok(format!(
                "  CA      : {}\n  key id  : {}{expired}",
                ca.subject.escape_debug(),
                ca.key_id
            ))
        }
        #[cfg(not(feature = "oms"))]
        Method::Certificate { .. } => {
            ExternalFormat::Oms.require()?;
            Ok(String::new())
        }
    }
}

fn read_small_text(file: &Path, max: u64) -> Result<String> {
    let meta = std::fs::metadata(file).map_err(|e| Error::io(file, e))?;
    if !meta.is_file() || meta.len() > max {
        return Err(Error::Refused(format!(
            "{} is not a file of the expected kind",
            file.display()
        )));
    }
    std::fs::read_to_string(file).map_err(|e| Error::io(file, e))
}

/// A scope as the operator types it: `under:` takes any existing folder and is
/// stored as its real path.
fn typed_scope(text: &str) -> Result<PublisherScope> {
    let Some(dir) = text.strip_prefix("under:") else {
        return PublisherScope::parse(text);
    };
    let real = Path::new(dir)
        .canonicalize()
        .map_err(|e| Error::io(Path::new(dir), e))?;
    let real = real
        .to_str()
        .ok_or_else(|| Error::Refused("the scope path is not valid UTF-8".into()))?;
    PublisherScope::parse(&format!("under:{real}"))
}

fn cmd_publisher(store: &TrustStore, action: PublisherAction, json: bool) -> Result<u8> {
    require_init(store)?;
    match action {
        PublisherAction::List => cmd_publisher_list(store, json),
        PublisherAction::Add {
            name,
            key,
            ca,
            identity,
            issuer,
            scope,
        } => {
            let method = match (key, ca, identity, issuer) {
                (Some(file), None, None, None) => Method::Key {
                    public_key: read_small_text(&file, 16 * 1024)?,
                },
                (None, Some(file), None, None) => Method::Certificate {
                    ca: read_small_text(&file, 64 * 1024)?,
                },
                (None, None, Some(identity), Some(issuer)) => Method::Sigstore { identity, issuer },
                _ => {
                    return Err(Error::Refused(
                        "give --key, --ca, or --identity with --issuer".into(),
                    ));
                }
            };
            let scope = scope
                .iter()
                .map(|s| typed_scope(s))
                .collect::<Result<_>>()?;
            let publisher = Publisher::new(&name, method, scope)?;
            let who = describe_method(&publisher.method)?;
            let key_id = publisher_key_id(&publisher.method)?;
            verified_store(store)?;
            if let Some(id) = &key_id
                && store.load_external()?.revocations.key_revoked(id)
            {
                return Err(Error::Refused(format!(
                    "{id} is on the revocation list; adding it would not make it trusted"
                )));
            }
            let scopes: Vec<String> = publisher.scope.iter().map(PublisherScope::render).collect();
            let every = match publisher.method {
                Method::Certificate { .. } => {
                    "\n  Trusts EVERY signing certificate this CA issues, now or later."
                }
                _ => "",
            };
            let summary = format!(
                "You are about to TRUST a publisher: what it signs will verify as TRUSTED within its scope.\n  name    : {name}\n  method  : {}\n{who}{every}\n  scope   : {}\nOnly continue if you got this from the publisher through a channel you trust.",
                publisher.method.as_str(),
                scopes.join(", ")
            );
            if !confirm(&summary)? {
                return Err(Error::Refused("nothing was added".into()));
            }
            let key = unlock(store)?;
            store.add_publisher(&key, &publisher)?;
            anchor_reminder(store);
            let method = publisher.method.as_str();
            let details =
                json!({ "name": name, "method": method, "key_id": key_id, "scope": scopes });
            log_event(store, "publisher-add", details.clone());
            if json {
                println!("{details}");
            } else {
                println!("Now trusting publisher {name} for {}", scopes.join(", "));
                if method == "sigstore" && store.load_external()?.sigstore_root.is_none() {
                    println!(
                        "Nothing verifies with it yet: import the Sigstore root with `heim publisher sigstore-root <trusted_root.json>`."
                    );
                }
            }
            Ok(0)
        }
        PublisherAction::Remove { name } => {
            verified_store(store)?;
            let external = store.load_external()?;
            let Some(found) = external.publishers.iter().find(|p| p.name == name) else {
                return Err(Error::Refused(format!("no publisher is named `{name}`")));
            };
            let summary = format!(
                "You are about to stop trusting publisher {name} ({}).\nWhat only it signed will no longer verify.",
                found.method.as_str()
            );
            if !confirm(&summary)? {
                return Err(Error::Refused("nothing was removed".into()));
            }
            let key = unlock(store)?;
            store.remove_publisher(&key, &name)?;
            anchor_reminder(store);
            log_event(store, "publisher-remove", json!({ "name": name }));
            if json {
                println!("{}", json!({ "name": name, "removed": true }));
            } else {
                println!("No longer trusting publisher {name}");
            }
            Ok(0)
        }
        PublisherAction::SigstoreRoot { file, max_age_days } => {
            cmd_sigstore_root(store, &file, max_age_days, json)
        }
    }
}

fn cmd_publisher_list(store: &TrustStore, json: bool) -> Result<u8> {
    // Only what a verification would use: a store that fails its checks is an
    // error, not a list.
    let external = store.load_external()?;
    let ts = now()?;
    let mut rows = Vec::new();
    for p in &external.publishers {
        let key_id = publisher_key_id(&p.method).ok().flatten();
        let revoked = key_id
            .as_ref()
            .is_some_and(|id| external.revocations.key_revoked(id));
        let (identity, issuer) = match &p.method {
            Method::Sigstore { identity, issuer } => (Some(identity), Some(issuer)),
            _ => (None, None),
        };
        rows.push(json!({
            "name": p.name,
            "method": p.method.as_str(),
            "key_id": key_id,
            "identity": identity,
            "issuer": issuer,
            "scope": p.scope.iter().map(PublisherScope::render).collect::<Vec<_>>(),
            "revoked": revoked,
        }));
    }
    let root = external.sigstore_root.as_ref().map(|r| {
        json!({
            "imported_at": r.imported_at,
            "max_age_days": r.max_age_days,
            "problem": r.check_fresh(ts).err(),
        })
    });
    if json {
        println!("{}", json!({ "publishers": rows, "sigstore_root": root }));
        return Ok(0);
    }
    if rows.is_empty() {
        println!("No publishers. Only native signatures can be TRUSTED.");
    }
    for (p, row) in external.publishers.iter().zip(&rows) {
        let who = [&row["key_id"], &row["identity"], &row["issuer"]]
            .into_iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("  ");
        let scopes: Vec<String> = p.scope.iter().map(PublisherScope::render).collect();
        let flag = if row["revoked"] == true {
            "  REVOKED"
        } else {
            ""
        };
        println!("{}  {}  {who}{flag}", p.name, p.method.as_str());
        println!("  scope: {}", scopes.join(", "));
    }
    if let Some(r) = &external.sigstore_root {
        println!(
            "Sigstore root: {}",
            r.check_fresh(ts).err().unwrap_or_else(|| format!(
                "imported {} day(s) ago, good for {}",
                (ts - r.imported_at) / 86_400,
                r.max_age_days
            ))
        );
    }
    Ok(0)
}

#[cfg(not(feature = "sigstore"))]
fn cmd_sigstore_root(_: &TrustStore, _: &Path, _: u32, _: bool) -> Result<u8> {
    ExternalFormat::Sigstore.require().map(|()| 1)
}

#[cfg(feature = "sigstore")]
fn cmd_sigstore_root(store: &TrustStore, file: &Path, max_age_days: u32, json: bool) -> Result<u8> {
    let text = read_small_text(file, 1024 * 1024)?;
    let info = crate::sigstore::describe_root(&text).map_err(Error::Refused)?;
    let digest = crypto::sha256_hex(text.as_bytes());
    let root = crate::publisher::SigstoreRoot::new(text, now()?, max_age_days)?;
    verified_store(store)?;
    let summary = format!(
        "You are about to {} the Sigstore trusted root. It decides which certificate authorities and logs are believed for every Sigstore publisher.\n  file    : {}\n  sha256  : {digest}\n  contains: {} certificate authority(ies), {} transparency log(s)\n  limit   : {max_age_days} days, then it must be imported again\nOnly continue if this file came from a Sigstore client that checked its signatures.",
        if store.load_external()?.sigstore_root.is_some() {
            "REPLACE"
        } else {
            "import"
        },
        file.display(),
        info.certificate_authorities,
        info.transparency_logs,
    );
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was imported".into()));
    }
    let key = unlock(store)?;
    store.set_sigstore_root(&key, &root)?;
    anchor_reminder(store);
    let details = json!({ "sha256": digest, "max_age_days": max_age_days });
    log_event(store, "sigstore-root", details.clone());
    if json {
        println!("{details}");
    } else {
        println!("Sigstore trusted root imported.");
    }
    Ok(0)
}

fn trust_state_of(store: &TrustStore, path: &Path) -> String {
    match now().and_then(|ts| Verifier::from_store(store, ts)) {
        Ok(v) => v.verify(path).state.as_str().to_owned(),
        Err(_) => TrustState::Error.as_str().to_owned(),
    }
}

/// After installing the skill, offer to sign it so `audit` and `status` can
/// vouch for it. Interactive terminals only; otherwise print how to do it.
fn offer_skill_signatures(store: &TrustStore, paths: &[PathBuf]) {
    let unsigned: Vec<&PathBuf> = paths
        .iter()
        .filter(|p| trust_state_of(store, p) != "TRUSTED")
        .collect();
    if unsigned.is_empty() {
        return;
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if !interactive {
        for p in unsigned {
            println!(
                "  note: skill is unsigned; run `heim sign {}` in your terminal to sign it",
                p.display()
            );
        }
        return;
    }
    let attempt = (|| -> Result<bool> {
        let mut plans = Vec::new();
        let mut summary = if unsigned.len() == 1 {
            "The installed skill is itself an instruction document. Sign it?".to_owned()
        } else {
            format!(
                "The {} installed skills are themselves instruction documents. Sign them all?",
                unsigned.len()
            )
        };
        for path in &unsigned {
            let plan = SignPlan::new(path, ScopeKind::Path, None, now()?)?;
            summary.push_str(&format!(
                "\n  file   : {}\n  digest : sha256:{}\n  scope  : {}",
                plan.document.display(),
                plan.digest,
                plan.scope.render()
            ));
            plans.push(plan);
        }
        if !confirm(&summary)? {
            return Ok(false);
        }
        let key = unlock(store)?;
        for plan in &plans {
            plan.write(&plan.sign(&key))?;
            log_event(
                store,
                "sign",
                json!({ "path": plan.document, "digest": format!("sha256:{}", plan.digest), "scope": plan.scope.render() }),
            );
        }
        Ok(true)
    })();
    match attempt {
        Ok(true) => println!("  skill(s) signed"),
        Ok(false) => println!("  skill(s) left unsigned (`heim sign <file>...` later)"),
        Err(e) => eprintln!("warning: could not sign the skill(s): {e}"),
    }
}

type Ask = (AskArg, String, u64);

fn check_ask(ask: Option<&Ask>, json: bool) -> Result<()> {
    if ask.is_some() && json {
        return Err(Error::Refused(
            "--ask prints the agent's answer as text; it cannot be combined with --json".into(),
        ));
    }
    if let Some((_, language, _)) = ask
        && !launcher::valid_language(language)
    {
        return Err(Error::Refused(
            "--answer-in must be a plain language name".into(),
        ));
    }
    Ok(())
}

/// Scanning needs no trust store; when there is a usable one, the trust state
/// of each file is shown for information.
fn trust_for_scan(store: &TrustStore) -> Option<impl Fn(&Path) -> Report> {
    if !store.is_initialized() {
        return None;
    }
    match skills::trust_of(store) {
        Ok(trust) => Some(trust),
        Err(e) => {
            eprintln!("warning: trust states are not shown: {e}");
            None
        }
    }
}

fn findings_of(f: &scan::FileScan) -> String {
    let each: Vec<String> = f
        .categories
        .iter()
        .map(|(c, n)| match n {
            1 => c.clone(),
            n => format!("{c} x{n}"),
        })
        .collect();
    each.join(", ")
}

fn cmd_scan(
    store: &TrustStore,
    root: &Path,
    all: bool,
    json: bool,
    ask: Option<Ask>,
) -> Result<u8> {
    let trust = trust_for_scan(store);
    let trust = trust.as_ref().map(|t| t as &scan::TrustOf<'_>);
    let report = ScanReport::run(root, trust)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "root": report.root,
                "scanned": report.files.len(),
                "high_risk": report.count(Triage::HighRisk),
                "review": report.count(Triage::Review),
                "quiet": report.count(Triage::Quiet),
                "truncated": report.truncated,
                "files": report.files,
                "skipped": report.skipped,
            }))
            .map_err(|e| Error::Config(e.to_string()))?
        );
        return Ok(report.exit_code());
    }
    println!("Heimdall scan of {}", report.root);
    println!(
        "{} file(s): {} high-risk, {} to review, {} quiet",
        report.files.len(),
        report.count(Triage::HighRisk),
        report.count(Triage::Review),
        report.count(Triage::Quiet)
    );
    for f in report
        .files
        .iter()
        .filter(|f| all || f.triage != Triage::Quiet)
    {
        println!(
            "  {:<9} {}{}",
            f.triage.as_str(),
            f.path,
            f.trust_state
                .as_deref()
                .map_or(String::new(), |t| format!("  [{t}]"))
        );
        if !f.categories.is_empty() {
            println!("            {}", findings_of(f));
        }
        if !f.references.is_empty() {
            println!("            refers to: {}", f.references.join(", "));
        }
    }
    for s in &report.skipped {
        println!("  skipped   {} ({})", s.path, s.reason);
    }
    if report.truncated {
        println!(
            "  stopped after {} files; scan a narrower directory",
            scan::MAX_FILES
        );
    }
    println!(
        "This is a pre-screen with fixed rules, not a verdict, and `quiet` does not mean safe.\n\
         Next: have your agent read `heim review <file>` for each flagged file as data (the heimdall skill describes how), or run this again with `--ask claude|codex`.\n\
         Nothing was installed, executed or marked TRUSTED."
    );
    if let Some((agent, language, timeout)) = ask {
        ask_agent(store, &report, agent, &language, timeout, trust)?;
    }
    Ok(report.exit_code())
}

/// Files listed per place unless `--all` asks for every one.
const SHOWN_PER_PLACE: usize = 10;

fn cmd_scan_global(
    store: &TrustStore,
    projects: &[PathBuf],
    all: bool,
    json: bool,
    ask: Option<Ask>,
) -> Result<u8> {
    let mut roots = Vec::new();
    for p in projects {
        if !p.is_dir() {
            return Err(Error::Refused(format!("{} is not a folder", p.display())));
        }
        roots.push(std::path::absolute(p).map_err(|e| Error::io(p, e))?);
    }
    let trust = trust_for_scan(store);
    let trust = trust.as_ref().map(|t| t as &scan::TrustOf<'_>);
    let report = GlobalReport::run(global::places(&store.paths, &roots), trust);
    let since = approve::since(store, trust);
    let code = report.exit_code().max(since.exit_code());
    if json {
        let look: Vec<&str> = report
            .to_look_at()
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "trust_checked": trust.is_some(),
                "to_look_at": look,
                "approved": since.to_json(),
                "places": report.places,
            }))
            .map_err(|e| Error::Config(e.to_string()))?
        );
        return Ok(code);
    }
    if report.places.is_empty() {
        println!("No agent on this machine loads instructions from a place heim knows.");
        since.print();
        return Ok(code);
    }
    if trust.is_none() {
        println!("Trust states are not shown: heim has no usable trust store (`heim setup`).");
    }
    print_places(&report, all, trust.is_some());
    since.print();
    println!(
        "The rules are fixed and `quiet` does not mean safe, least of all for code: only a few unmistakable commands are recognised in it. Compiled programs and YAML settings are not read.\n\
         Next: `heim review <file>`, then `heim sign <file>` for what you accept. `--all` lists every file; `--ask claude|codex` has your agent judge the flagged ones.\n\
         Nothing was changed or marked TRUSTED."
    );
    if let Some((agent, language, timeout)) = ask {
        let listed = ScanReport {
            root: "the places where the agents of this machine load instructions".into(),
            // Settings can hold tokens: they stay on this machine.
            files: report
                .to_look_at()
                .into_iter()
                .filter(|f| f.kind != scan::Kind::Config)
                .cloned()
                .collect(),
            skipped: Vec::new(),
            truncated: report.places.iter().any(|p| p.scan.truncated),
        };
        ask_agent(store, &listed, agent, &language, timeout, trust)?;
    }
    Ok(code)
}

fn print_places(report: &GlobalReport, all: bool, trust: bool) {
    let empty = |p: &PlaceScan| p.scan.files.is_empty() && p.scan.skipped.is_empty();
    let places = report.places.iter();
    for p in places.filter(|p| p.place.origin == Origin::Project || !empty(p)) {
        print_place(p, all, trust);
    }
    let look = report.to_look_at().len();
    let files: usize = report.places.iter().map(|p| p.scan.files.len()).sum();
    println!(
        "\n{files} file(s) in {} place(s), {look} to look at.",
        report.places.len()
    );
}

fn print_place(p: &PlaceScan, all: bool, trust: bool) {
    let origin = match p.place.origin {
        Origin::ThirdParty => " (downloaded)",
        Origin::Memory => " (written by the agent)",
        Origin::Yours | Origin::Project => "",
    };
    let who = match p.place.agents.is_empty() {
        true => String::new(),
        false => format!("{} ", p.place.agents.join(", ")),
    };
    println!(
        "\n{who}{}{origin}: {}",
        p.place.what,
        p.place.path.display()
    );
    let files = &p.scan.files;
    let code = files.iter().filter(|f| f.kind == scan::Kind::Code).count();
    let mut counts = vec![format!("{} file(s)", files.len())];
    if code > 0 {
        counts[0].push_str(&format!(", {code} of them code"));
    }
    if trust {
        let (trusted, unsigned) = (
            p.in_state(TrustState::Trusted),
            p.in_state(TrustState::Unsigned),
        );
        counts.push(format!("{trusted} trusted"));
        counts.push(format!("{unsigned} unsigned"));
        match files.len() - trusted - unsigned {
            0 => {}
            n => counts.push(format!("{n} WITH A SIGNATURE THAT DOES NOT HOLD")),
        }
    }
    for t in [Triage::HighRisk, Triage::Review] {
        match p.scan.count(t) {
            0 => {}
            n => counts.push(format!("{n} {}", t.as_str())),
        }
    }
    println!("  {}", counts.join(", "));
    let listed: Vec<&scan::FileScan> = files.iter().filter(|f| all || p.worth_showing(f)).collect();
    let limit = if all { usize::MAX } else { SHOWN_PER_PLACE };
    for f in listed.iter().take(limit) {
        let state = f.trust_state.as_deref().unwrap_or("-");
        let path = Path::new(&f.path);
        let path = match path.strip_prefix(&p.place.path) {
            Ok(short) if !short.as_os_str().is_empty() => short,
            _ => path,
        };
        println!(
            "  {state:<14} {:<9} {}",
            f.triage.as_str(),
            shown_up_to(&path.to_string_lossy(), 200)
        );
        let why = match f.categories.is_empty() {
            true => "points to scripts".to_owned(),
            false => findings_of(f),
        };
        if f.triage != Triage::Quiet && f.active.is_empty() {
            println!("  {:24} {why}", "");
        }
        for a in f.active.iter().take(limit) {
            let alarm = a.alarm.map_or(String::new(), |w| format!("  <-- {w}"));
            println!(
                "  {:24} {:<8} {}: {}{alarm}",
                "",
                a.effect.as_str(),
                a.at,
                a.what
            );
        }
        if f.active.len() > limit {
            println!("  {:24} and {} more (--all)", "", f.active.len() - limit);
        }
    }
    let elsewhere = files.iter().filter(|f| !f.active.is_empty()).count();
    if p.place.origin == Origin::ThirdParty && elsewhere > 0 && !all {
        println!("  {elsewhere} file(s) add hooks or servers (--all shows each)");
    }
    if listed.len() > limit {
        println!("  and {} more to look at (--all)", listed.len() - limit);
    }
    for s in p.scan.skipped.iter().take(limit) {
        println!("  skipped {} ({})", shown_up_to(&s.path, 200), s.reason);
    }
    if p.scan.skipped.len() > limit {
        println!(
            "  and {} more skipped (--all)",
            p.scan.skipped.len() - limit
        );
    }
    if p.scan.truncated {
        println!(
            "  stopped after {} files: the rest was NOT looked at",
            scan::MAX_FILES
        );
    }
}

fn ask_agent(
    store: &TrustStore,
    report: &ScanReport,
    agent: AskArg,
    language: &str,
    timeout_secs: u64,
    trust_of: Option<&scan::TrustOf<'_>>,
) -> Result<()> {
    if report.files.iter().all(|f| f.triage == Triage::Quiet) {
        println!("\nNothing was flagged, so the agent was not asked.");
        return Ok(());
    }
    let kind = match agent {
        AskArg::Claude => launcher::AgentKind::Claude,
        AskArg::Codex => launcher::AgentKind::Codex,
    };
    let work = tempfile::tempdir().map_err(|e| Error::io(Path::new("tempdir"), e))?;
    let review_of = |f: &scan::FileScan| -> std::result::Result<String, String> {
        let path = Path::new(&f.path);
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let trust = match trust_of {
            Some(t) => t(path),
            None => Report::new(path, TrustState::Error, "not checked"),
        };
        review::review(&f.path, &bytes, &trust).map(|r| r.framed)
    };
    let prompt = launcher::build_prompt(report, language, &review_of);
    let inv = launcher::invocation(kind, work.path());
    println!(
        "\nAsking {} (read-only: {}) about the flagged files...",
        kind.name(),
        match kind {
            launcher::AgentKind::Claude => "no tools",
            launcher::AgentKind::Codex => "read-only sandbox",
        }
    );
    log_event(
        store,
        "scan-ask",
        json!({ "agent": kind.name(), "root": report.root }),
    );
    let answer = launcher::run(
        &inv,
        &prompt,
        work.path(),
        std::time::Duration::from_secs(timeout_secs),
    )?;
    println!("\n{}", answer.trim());
    println!("\n(Triage by your agent, not a trust state. Nothing was signed or marked TRUSTED.)");
    Ok(())
}

fn cmd_review(store: &TrustStore, file: &Path, json: bool) -> Result<u8> {
    let meta = std::fs::metadata(file).map_err(|e| Error::io(file, e))?;
    if !meta.is_file() {
        return Err(Error::Refused(format!(
            "{} is not a regular file",
            file.display()
        )));
    }
    let bytes = std::fs::read(file).map_err(|e| Error::io(file, e))?;
    // Review works without a trust store; the state is then simply ERROR.
    let trust = match now().and_then(|ts| Verifier::from_store(store, ts)) {
        Ok(v) => v.verify(file),
        Err(e) => Report::new(
            file,
            TrustState::Error,
            format!("trust store unavailable: {e}"),
        ),
    };
    let reviewed =
        review::review(&file.to_string_lossy(), &bytes, &trust).map_err(Error::Refused)?;
    if json {
        let mut value =
            serde_json::to_value(&reviewed.review).map_err(|e| Error::Config(e.to_string()))?;
        value["framed"] = Value::String(reviewed.framed);
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| Error::Config(e.to_string()))?
        );
    } else {
        print!("{}", reviewed.framed);
    }
    Ok(0)
}

fn cmd_key(store: &TrustStore, action: KeyAction, json: bool) -> Result<u8> {
    require_init(store)?;
    let (event, key_id) = match action {
        KeyAction::Protect => {
            if store.key_format()? != Format::Legacy {
                return Err(Error::Refused(
                    "the private key is already protected (use `heim key passwd` to change the passphrase)".into(),
                ));
            }
            let pass = ask_new_passphrase()?;
            (
                "key-protect",
                store.protect(pass.as_bytes(), KdfParams::STRONG)?,
            )
        }
        KeyAction::Passwd => {
            let old = ask_passphrase("Current passphrase: ")?;
            let new = ask_new_passphrase()?;
            (
                "key-passwd",
                store.change_passphrase(old.as_bytes(), new.as_bytes(), KdfParams::STRONG)?,
            )
        }
    };
    log_event(store, event, json!({ "key_id": key_id }));
    if json {
        println!("{}", json!({ "key_id": key_id, "protected": true }));
    } else {
        println!(
            "Private key sealed (argon2id + xchacha20poly1305). Authority unchanged: {key_id}"
        );
        if event == "key-protect" {
            println!(
                "Note: the old plaintext file was replaced, not securely erased; copies in backups or snapshots may remain."
            );
        }
    }
    Ok(0)
}

fn cmd_store(store: &TrustStore, action: StoreAction, json: bool) -> Result<u8> {
    require_init(store)?;
    match action {
        StoreAction::Seal => {
            require_terminal()?;
            let snapshot = store.read_snapshot()?;
            let public = store.load_public()?;
            store.check_seal(&public)?;
            let key_id = crypto::key_id(&public);
            let revocations = store.load_revocations()?;
            let mut summary = format!(
                "You are about to sign the current contents of the trust store as the truth:\n  authority   : {key_id}\n  revocations : {} key(s), {} document(s)\n  authorities : {} file(s)",
                revocations.keys.len(),
                revocations.documents.len(),
                snapshot.authority_files.len()
            );
            for name in snapshot.authority_files.keys() {
                summary.push_str(&format!("\n    - {name}"));
            }
            match store.integrity() {
                Ok(m) => summary.push_str(&format!(
                    "\nChanges since the last seal (sequence {}): none",
                    m.sequence
                )),
                Err(e) => summary.push_str(&format!("\nSince the last seal: {e}")),
            }
            summary.push_str(
                "\nIf you did not make these changes yourself, answer no and investigate.",
            );
            if !confirm(&summary)? {
                return Err(Error::Refused("sealing cancelled".into()));
            }
            let key = unlock(store)?;
            let sequence = store.seal(&key)?;
            anchor_reminder(store);
            log_event(
                store,
                "store-seal",
                json!({ "key_id": key_id, "sequence": sequence }),
            );
            if json {
                println!("{}", json!({ "sealed": true, "sequence": sequence }));
            } else {
                println!("Trust store sealed (sequence {sequence}).");
            }
            Ok(0)
        }
    }
}

/// One line for `status`: the integrity of the trust store.
fn store_integrity_line(store: &TrustStore) -> (String, bool) {
    match store.integrity() {
        Ok(m) => (format!("sealed (sequence {})", m.sequence), true),
        Err(Error::StoreIntegrity(msg)) => (format!("NOT VERIFIED: {msg}"), false),
        Err(e) => (format!("NOT VERIFIED: {e}"), false),
    }
}

fn key_protection(store: &TrustStore) -> &'static str {
    match store.key_format() {
        Ok(Format::Encrypted) => "encrypted (argon2id, xchacha20poly1305)",
        Ok(Format::Legacy) => "PLAINTEXT: run `heim key protect`",
        Ok(Format::Unknown) => "unrecognized format",
        Err(_) => "unreadable",
    }
}
