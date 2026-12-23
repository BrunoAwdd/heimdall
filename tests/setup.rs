//! `heim setup`: the plan an agent can read, the refusal it gets without a
//! terminal, and the pointers `status` gives.

mod common;

use std::fs;
use std::process::{Command, Output};

use common::*;
use heimdall::crypto;

fn run(env: &Env, args: &[&str]) -> Output {
    let empty = env.tmp.path().join("empty-bin");
    fs::create_dir_all(&empty).unwrap();
    Command::new(env!("CARGO_BIN_EXE_heim"))
        .args(args)
        .current_dir(&env.work)
        .env("HOME", &env.home)
        .env("PATH", &empty)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        // Windows: Goose is looked up under %APPDATA%, outside the fake HOME.
        .env_remove("APPDATA")
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn the_plan_on_a_fresh_machine_changes_nothing_and_needs_no_terminal() {
    let env = Env::uninitialized();
    let o = run(&env, &["setup", "--plan", "--agent", "claude"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("create your signing key"), "{t}");
    assert!(t.contains("install the Heimdall policy"), "{t}");
    assert!(t.contains("only a plan"), "{t}");
    assert!(
        !env.home.join(".config").exists(),
        "the plan wrote something"
    );
    assert!(!env.home.join(".claude").exists());
}

#[test]
fn applying_without_a_terminal_is_refused_with_instructions_for_an_agent() {
    let env = Env::uninitialized();
    let o = run(&env, &["setup", "--agent", "claude"]);
    assert_eq!(code(&o), 1);
    let t = text(&o);
    assert!(t.contains("your own terminal"), "{t}");
    assert!(t.contains("setup --plan"), "{t}");
    assert!(t.contains("never in this chat"), "{t}");
    assert!(!env.home.join(".config").exists());
    assert!(!env.home.join(".claude").exists());
}

#[test]
fn plan_json_says_who_applies_it() {
    let env = Env::new();
    let v = json(&run(
        &env,
        &["--json", "setup", "--plan", "--agent", "claude"],
    ));
    assert_eq!(v["nothing_to_do"], false);
    assert_eq!(v["apply_with"], "heim setup");
    assert!(v["who_applies"].as_str().unwrap().contains("terminal"));
    assert_eq!(v["agents"][0], "claude");
    assert!(v["blocked"].as_array().unwrap().is_empty());
    let steps = v["to_do"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s.as_str().unwrap().contains("sign the 1 Heimdall skill"))
    );
    assert!(
        !steps
            .iter()
            .any(|s| s.as_str().unwrap().contains("create your signing key"))
    );
}

#[test]
fn a_plaintext_key_is_protected_by_setup() {
    let env = Env::new();
    fs::write(
        env.store.paths.private_key(),
        crypto::encode_private_key(&env.key()).as_bytes(),
    )
    .unwrap();
    let t = text(&run(&env, &["setup", "--plan", "--agent", "claude"]));
    assert!(t.contains("protect your private key"), "{t}");
}

#[test]
fn a_store_that_does_not_match_its_manifest_is_never_blessed() {
    let env = Env::new();
    fs::write(
        env.store.paths.revocations(),
        b"{\"version\":1,\"keys\":[],\"documents\":[]} \n",
    )
    .unwrap();
    let o = run(&env, &["setup", "--plan", "--agent", "claude"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("STOP"), "{t}");
    assert!(t.contains("will not bless it"), "{t}");
    assert!(!t.contains("seal the trust store"), "{t}");
}

#[test]
fn with_no_agent_found_the_plan_says_how_to_name_one() {
    let env = Env::new();
    let o = run(&env, &["setup", "--plan"]);
    assert_eq!(code(&o), 1);
    let t = text(&o);
    assert!(t.contains("no supported agent was detected"), "{t}");
    assert!(t.contains("--agent <name>"), "{t}");
}

#[test]
fn an_unsealed_store_is_sealed_by_setup_not_by_hand() {
    let env = Env::new();
    fs::remove_file(env.store.paths.manifest()).unwrap();
    let t = text(&run(&env, &["setup", "--plan", "--agent", "claude"]));
    assert!(t.contains("seal the trust store"), "{t}");
}

#[test]
fn status_points_to_setup_and_says_who_runs_it() {
    let env = Env::uninitialized();
    let v = json(&run(&env, &["--json", "status"]));
    let steps = v["next_steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["command"], "heim setup");
    assert_eq!(steps[0]["required"], true);
    assert!(steps[0]["who"].as_str().unwrap().contains("terminal"));
    let human = text(&run(&env, &["status"]));
    assert!(human.contains("heim setup"), "{human}");
}

#[test]
fn a_healthy_status_has_nothing_to_do_and_a_found_agent_is_only_suggested() {
    let env = Env::new();
    let v = json(&run(&env, &["--json", "status"]));
    assert_eq!(v["health"], "ok");
    assert!(v["next_steps"].as_array().unwrap().is_empty());

    fs::create_dir_all(env.home.join(".qwen")).unwrap();
    let v = json(&run(&env, &["--json", "status"]));
    assert_eq!(v["health"], "ok");
    let steps = v["next_steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["required"], false);
    assert!(steps[0]["why"].as_str().unwrap().contains("qwen"));
}

#[test]
fn a_skill_that_is_not_signed_is_pointed_at_setup() {
    let env = Env::new();
    assert_eq!(code(&run(&env, &["install", "--agent", "claude"])), 0);
    let v = json(&run(&env, &["--json", "status"]));
    assert_eq!(v["health"], "degraded");
    let steps = v["next_steps"].as_array().unwrap();
    assert_eq!(steps[0]["command"], "heim setup");
    assert_eq!(steps[0]["required"], true);
}

#[test]
fn the_help_tells_a_newcomer_where_to_start() {
    let env = Env::uninitialized();
    let t = text(&run(&env, &["--help"]));
    assert!(t.contains("New here? Run `heim setup`"), "{t}");
}
