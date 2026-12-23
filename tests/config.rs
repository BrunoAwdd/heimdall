mod common;

use std::fs;
use std::process::Command;

use common::*;
use heimdall::config::Config;
use heimdall::verifier::TrustState;

const GOOD: &str = "version = 1\ntelemetry = false\nmode = \"advisory\"\n";

#[test]
fn init_writes_a_config_that_reads_back_as_the_defaults() {
    let env = Env::new();
    assert_eq!(env.store.load_config().unwrap(), Config::default());
    assert_eq!(Config::parse(GOOD).unwrap(), Config::default());
}

#[test]
fn a_missing_config_means_the_conservative_defaults() {
    let env = Env::new();
    fs::remove_file(env.store.paths.config_file()).unwrap();
    assert_eq!(env.store.load_config().unwrap(), Config::default());
}

#[test]
fn unknown_fields_typos_and_bad_values_are_errors() {
    let cases = [
        format!("{GOOD}extra = 1\n"),
        format!("{GOOD}default_expiry_day = 30\n"),
        "version = 1\ntelemetry = false\n".to_owned(),
        "version = 2\ntelemetry = false\nmode = \"advisory\"\n".to_owned(),
        "version = 1\ntelemetry = true\nmode = \"advisory\"\n".to_owned(),
        "version = 1\ntelemetry = false\nmode = \"enforced\"\n".to_owned(),
        "version = 1\ntelemetry = false\nmode = \"Advisory\"\n".to_owned(),
        format!("{GOOD}default_expiry_days = 0\n"),
        format!("{GOOD}default_expiry_days = 3651\n"),
        format!("{GOOD}default_expiry_days = -5\n"),
        format!("{GOOD}default_expiry_days = \"30\"\n"),
        "not toml at all {{{".to_owned(),
        format!("{GOOD}{}", "# padding\n".repeat(3000)),
    ];
    for text in cases {
        assert!(Config::parse(&text).is_err(), "accepted: {text:.80}");
    }
}

#[test]
fn enforced_mode_is_refused_with_an_honest_message() {
    let err = Config::parse("version = 1\ntelemetry = false\nmode = \"enforced\"\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("not available"), "{err}");
}

#[test]
fn a_valid_default_expiry_is_accepted_and_round_trips() {
    let text = format!("{GOOD}default_expiry_days = 90\n");
    let c = Config::parse(&text).unwrap();
    assert_eq!(c.default_expiry_days, Some(90));
    assert_eq!(Config::parse(&c.to_text().unwrap()).unwrap(), c);
}

#[test]
fn non_utf8_config_is_an_error() {
    let env = Env::new();
    fs::write(env.store.paths.config_file(), [0xff, 0xfe, 0x00]).unwrap();
    assert!(env.store.load_config().is_err());
}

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
fn a_broken_config_blocks_install_and_sign_but_never_changes_a_verdict() {
    let env = Env::new();
    let doc = env.doc("AGENTS.md", "# rules\n");
    env.sign_default(&doc);
    fs::write(env.store.paths.config_file(), format!("{GOOD}oops = 1\n")).unwrap();

    // Verification does not read the file at all.
    assert_eq!(env.verify(&doc).state, TrustState::Trusted);
    assert_eq!(
        run(&env, &["verify", doc.to_str().unwrap()]).status.code(),
        Some(0)
    );

    // Install refuses and leaves the agent files alone.
    assert_eq!(
        run(&env, &["install", "--agent", "all"]).status.code(),
        Some(1)
    );
    assert!(!env.home.join(".claude/CLAUDE.md").exists());

    // Status still runs and says what is wrong.
    let out = run(&env, &["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["config_ok"], false);
    assert!(v["config_error"].as_str().unwrap().contains("oops"));
}

#[test]
fn status_reports_the_configured_mode() {
    let env = Env::new();
    let out = run(&env, &["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["mode"], "advisory");
    assert_eq!(v["config_ok"], true);
}
