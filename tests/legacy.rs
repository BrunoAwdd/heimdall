//! Leftovers of the old name (MDTrust): found, offered for removal, and removed
//! without touching anything that is not ours.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use common::*;
use heimdall::{policy, skill};

const OLD_BLOCK: &str = "<!-- BEGIN MDTRUST POLICY v1 -->\n## MDTrust Global Instruction Policy\n\n- Check it with `mdtrust verify <file> --json`.\n<!-- END MDTRUST POLICY -->\n";
const OLD_SKILL: &str = "---\nname: mdtrust\n---\n<!-- mdtrust-managed v1 -->\nold\n";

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
        .env_remove("APPDATA")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn claude_md(env: &Env) -> PathBuf {
    env.home.join(".claude/CLAUDE.md")
}

fn old_skill(env: &Env) -> PathBuf {
    env.home.join(".claude/skills/mdtrust/SKILL.md")
}

fn leftovers(env: &Env) {
    fs::create_dir_all(env.home.join(".claude/skills/mdtrust")).unwrap();
    fs::write(
        claude_md(env),
        format!("# my own rules\n\nkeep this\n\n{OLD_BLOCK}"),
    )
    .unwrap();
    fs::write(old_skill(env), OLD_SKILL).unwrap();
    fs::write(old_skill(env).with_extension("md.sig"), "old signature\n").unwrap();
}

#[test]
fn the_plan_offers_to_remove_what_the_rename_left_behind() {
    let env = Env::new();
    leftovers(&env);
    let t = text(&run(&env, &["setup", "--plan", "--agent", "claude"]));
    assert!(t.contains("remove the old MDTrust policy and skill"), "{t}");
    assert!(t.contains("claude"), "{t}");
    // Planning changes nothing.
    assert!(
        fs::read_to_string(claude_md(&env))
            .unwrap()
            .contains("MDTRUST POLICY")
    );
    assert!(old_skill(&env).exists());
}

#[test]
fn status_reports_the_old_name_and_points_to_setup() {
    let env = Env::new();
    leftovers(&env);
    let o = run(&env, &["--json", "status"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["health"], "degraded");
    assert!(
        v["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap().contains("old name (MDTrust)"))
    );
    assert_eq!(v["next_steps"][0]["command"], "heim setup");
}

#[test]
fn uninstall_removes_the_old_block_and_skill_and_keeps_the_users_text() {
    let env = Env::new();
    leftovers(&env);
    let o = run(&env, &["uninstall", "--agent", "claude"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let after = fs::read_to_string(claude_md(&env)).unwrap();
    assert!(!after.contains("MDTRUST"), "{after}");
    assert!(after.contains("# my own rules") && after.contains("keep this"));
    assert!(!old_skill(&env).exists());
    assert!(!old_skill(&env).with_extension("md.sig").exists());
    assert!(!env.home.join(".claude/skills/mdtrust").exists());
}

#[test]
fn library_removal_keeps_everything_else_and_saves_a_backup() {
    let env = Env::new();
    leftovers(&env);
    assert!(policy::has_legacy_block(&claude_md(&env)));
    assert_eq!(
        policy::remove_legacy_block(&claude_md(&env)).unwrap(),
        policy::Outcome::Removed
    );
    assert_eq!(
        fs::read_to_string(claude_md(&env)).unwrap(),
        "# my own rules\n\nkeep this\n"
    );
    let backup = env.home.join(".claude/CLAUDE.md.heimdall-bak");
    assert!(
        fs::read_to_string(backup)
            .unwrap()
            .contains("MDTRUST POLICY")
    );
    assert!(!policy::has_legacy_block(&claude_md(&env)));
    // A second run finds nothing.
    assert_eq!(
        policy::remove_legacy_block(&claude_md(&env)).unwrap(),
        policy::Outcome::NotInstalled
    );
}

#[test]
fn a_file_that_held_only_the_old_block_is_removed_entirely() {
    let env = Env::new();
    fs::create_dir_all(env.home.join(".claude")).unwrap();
    fs::write(claude_md(&env), OLD_BLOCK).unwrap();
    policy::remove_legacy_block(&claude_md(&env)).unwrap();
    assert!(!claude_md(&env).exists());
}

#[test]
fn a_damaged_old_block_and_somebody_elses_skill_are_left_alone() {
    let env = Env::new();
    fs::create_dir_all(env.home.join(".claude/skills/mdtrust")).unwrap();
    // One marker without the other: not ours to guess about.
    let damaged = "keep\n<!-- BEGIN MDTRUST POLICY v1 -->\nhalf a block\n";
    fs::write(claude_md(&env), damaged).unwrap();
    assert!(!policy::has_legacy_block(&claude_md(&env)));
    assert!(policy::remove_legacy_block(&claude_md(&env)).is_err());
    assert_eq!(fs::read_to_string(claude_md(&env)).unwrap(), damaged);

    // A skill that happens to be called mdtrust but is not ours stays.
    fs::write(old_skill(&env), "---\nname: mdtrust\n---\nsomeone else's\n").unwrap();
    let new_path = env.home.join(".claude/skills/heimdall/SKILL.md");
    assert!(!skill::has_legacy(&new_path));
    assert_eq!(
        skill::remove_legacy(&new_path).unwrap(),
        policy::Outcome::NotInstalled
    );
    assert!(old_skill(&env).exists());
}
