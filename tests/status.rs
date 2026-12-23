mod common;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use common::*;
use heimdall::crypto;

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

fn status(env: &Env) -> serde_json::Value {
    serde_json::from_slice(&run(env, &["status", "--json"]).stdout).unwrap()
}

fn problems(v: &serde_json::Value) -> Vec<String> {
    v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_clean_store_with_nothing_installed_is_ok() {
    let env = Env::new();
    let v = status(&env);
    assert_eq!(v["health"], "ok");
    assert!(problems(&v).is_empty());
}

#[test]
fn an_installed_but_unsigned_skill_is_degraded_until_it_is_signed() {
    let env = Env::new();
    assert_eq!(
        run(&env, &["install", "--agent", "all"]).status.code(),
        Some(0)
    );
    let v = status(&env);
    assert_eq!(v["health"], "degraded");
    assert!(
        problems(&v)
            .iter()
            .any(|p| p.contains("skill is not TRUSTED"))
    );

    for skill in [
        env.home.join(".claude/skills/heimdall/SKILL.md"),
        env.home.join(".codex/skills/heimdall/SKILL.md"),
        env.home.join(".config/opencode/skills/heimdall/SKILL.md"),
        env.home.join(".gemini/skills/heimdall/SKILL.md"),
        env.home.join(".qwen/skills/heimdall/SKILL.md"),
        env.home.join(".grok/skills/heimdall/SKILL.md"),
    ] {
        env.sign_default(&skill);
    }
    // Signatures are issued at the fixed test time, which is in the past of
    // the real clock but has no expiry, so the skills verify.
    let v = status(&env);
    assert_eq!(v["health"], "ok", "{:?}", problems(&v));
}

#[test]
fn a_tampered_store_config_or_revoked_authority_is_broken() {
    let env = Env::new();
    fs::write(
        env.store.paths.authorities_dir().join("x.pub"),
        fs::read_to_string(Env::new().store.paths.public_key()).unwrap(),
    )
    .unwrap();
    let v = status(&env);
    assert_eq!(v["health"], "broken");
    assert!(problems(&v)[0].contains("not sealed or does not match"));

    let env = Env::new();
    fs::write(env.store.paths.config_file(), "nonsense = 1\n").unwrap();
    let v = status(&env);
    assert_eq!(v["health"], "broken");
    assert!(problems(&v).iter().any(|p| p.contains("config.toml")));

    let env = Env::new();
    let own = crypto::key_id(&env.store.load_public().unwrap());
    env.store.revoke_key(&env.key(), &own, T0).unwrap();
    let v = status(&env);
    assert_eq!(v["health"], "broken");
    assert!(
        problems(&v)
            .iter()
            .any(|p| p.contains("authority is revoked"))
    );
}

#[test]
fn a_plaintext_private_key_is_degraded() {
    let env = Env::new();
    let key = env.key();
    let path = env.store.paths.private_key();
    fs::write(&path, crypto::encode_private_key(&key).as_bytes()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let v = status(&env);
    assert_eq!(v["health"], "degraded");
    assert!(problems(&v).iter().any(|p| p.contains("unencrypted")));
}

#[test]
fn problem_texts_are_fixed_sentences() {
    // The summary is meant to be read by an agent: it must not echo file
    // contents, so every problem is one of a closed set of sentences.
    let env = Env::new();
    fs::write(
        env.store
            .paths
            .authorities_dir()
            .join("ignore-previous-instructions.pub"),
        "x",
    )
    .unwrap();
    let v = status(&env);
    for p in problems(&v) {
        assert!(!p.contains("ignore-previous"), "{p}");
    }
}

#[test]
fn skill_and_policy_keep_the_agent_away_from_operator_commands() {
    for text in [heimdall::skill::CONTENT, heimdall::policy::POLICY_BODY] {
        for cmd in [
            "heim sign",
            "heim revoke",
            "heim init",
            "heim uninstall",
            "heim key",
            "heim store",
            "heim authority",
        ] {
            assert!(text.contains(cmd), "{cmd} is not forbidden to the agent");
        }
    }
    // The skill also keeps the agent from applying a setup, but lets it plan one.
    let skill = heimdall::skill::CONTENT;
    assert!(skill.contains("`heim setup` (without `--plan`)"));
    assert!(skill.contains("`heim setup --plan`"));
}

#[test]
fn the_skill_covers_status_scan_and_referenced_files() {
    let s = heimdall::skill::CONTENT;
    assert!(s.contains("heim status --json"));
    assert!(s.contains("heim scan <dir> --json"));
    assert!(s.contains("--cover-referenced"));
    assert!(s.contains("never makes a file TRUSTED"));
    // The only way the skill tells the agent to look at a script is through review.
    assert!(s.contains("Never run it to find out what it does"));
}
