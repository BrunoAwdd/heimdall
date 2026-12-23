mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::*;

/// PATH holds only an empty directory, so no real agent binary is "detected".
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

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn has_block(p: &Path) -> bool {
    fs::read_to_string(p).is_ok_and(|t| t.contains("BEGIN HEIMDALL POLICY"))
}

fn policy_files(env: &Env) -> [(&'static str, std::path::PathBuf); 9] {
    [
        ("claude", env.home.join(".claude/CLAUDE.md")),
        ("codex", env.home.join(".codex/AGENTS.md")),
        ("opencode", env.home.join(".config/opencode/AGENTS.md")),
        ("gemini", env.home.join(".gemini/GEMINI.md")),
        ("qwen", env.home.join(".qwen/QWEN.md")),
        ("grok", env.home.join(".grok/AGENTS.md")),
        (
            "windsurf",
            env.home.join(".codeium/windsurf/memories/global_rules.md"),
        ),
        ("goose", env.home.join(".config/goose/.goosehints")),
        ("amp", env.home.join(".config/amp/AGENTS.md")),
    ]
}

#[test]
fn each_builtin_agent_gets_its_policy_in_the_file_it_reads() {
    for name in [
        "claude", "codex", "opencode", "gemini", "qwen", "grok", "windsurf", "goose", "amp",
    ] {
        let env = Env::new();
        assert_eq!(code(&run(&env, &["install", "--agent", name])), 0, "{name}");
        for (other, path) in &policy_files(&env) {
            assert_eq!(has_block(path), *other == name, "{name} vs {other}");
        }
    }
}

#[test]
fn skills_go_where_each_agent_loads_them_and_amp_has_none() {
    let env = Env::new();
    assert_eq!(code(&run(&env, &["install", "--agent", "all"])), 0);
    for rel in [
        ".claude/skills/heimdall/SKILL.md",
        ".codex/skills/heimdall/SKILL.md",
        ".config/opencode/skills/heimdall/SKILL.md",
        ".gemini/skills/heimdall/SKILL.md",
        ".qwen/skills/heimdall/SKILL.md",
        ".grok/skills/heimdall/SKILL.md",
    ] {
        assert!(env.home.join(rel).exists(), "{rel}");
    }
    assert!(!env.home.join(".config/amp/skills").exists());
    assert!(has_block(&env.home.join(".config/amp/AGENTS.md")));
}

#[test]
fn goose_uses_appdata_on_windows_and_the_config_home_elsewhere() {
    use heimdall::adapters::builtin;
    use heimdall::trust_store::Paths;
    let base = std::env::temp_dir();
    let (home, xdg, appdata) = (base.join("h"), base.join("xdg"), base.join("appdata"));
    let mut paths = Paths::new(
        &home,
        Some(xdg.to_string_lossy().into_owned()),
        None,
        None,
        None,
    );
    let goose = |p: &Paths| {
        builtin(p)
            .into_iter()
            .find(|a| a.name == "goose")
            .unwrap()
            .target
    };
    assert_eq!(goose(&paths), xdg.join("goose").join(".goosehints"));
    paths.app_data = Some(appdata.clone());
    assert_eq!(
        goose(&paths),
        appdata.join("Block/goose/config").join(".goosehints")
    );
}

#[test]
fn the_policy_block_fits_the_smallest_rules_file_limit() {
    // Windsurf's older limit is 6,000 characters for the whole global file.
    assert!(
        heimdall::policy::managed_block().chars().count() < 4_000,
        "the block must leave room for the user's own rules"
    );
}

#[test]
fn opencode_follows_xdg_config_home() {
    let env = Env::uninitialized();
    let xdg = env.tmp.path().join("xdg");
    let with_xdg = |args: &[&str], stdin: Option<&str>| {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_heim"))
            .args(args)
            .env("HOME", &env.home)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("XDG_DATA_HOME", env.tmp.path().join("xdg-data"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .env_remove("APPDATA")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.unwrap_or("").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    assert_eq!(
        code(&with_xdg(
            &["init", "--passphrase-stdin"],
            Some("a long enough passphrase\n")
        )),
        0
    );
    let out = with_xdg(&["install", "--agent", "opencode"], None);
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(has_block(&xdg.join("opencode/AGENTS.md")));
    assert!(!env.home.join(".config/opencode").exists());
}

#[test]
fn auto_installs_only_where_an_agent_is_in_use() {
    let env = Env::new();
    // Nothing in use: refuse, create nothing.
    let out = run(&env, &["install", "--agent", "auto"]);
    assert_eq!(code(&out), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("no supported agent was detected"));
    assert!(policy_files(&env).iter().all(|(_, p)| !p.exists()));

    // Gemini and Qwen have a config directory: only they are installed.
    fs::create_dir_all(env.home.join(".gemini")).unwrap();
    fs::create_dir_all(env.home.join(".qwen")).unwrap();
    assert_eq!(code(&run(&env, &["install", "--agent", "auto"])), 0);
    for (name, path) in policy_files(&env) {
        assert_eq!(
            has_block(&path),
            matches!(name, "gemini" | "qwen"),
            "{name}"
        );
    }
}

#[cfg(unix)]
#[test]
fn an_agent_found_on_path_counts_as_in_use() {
    let env = Env::new();
    let bin = env.tmp.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("opencode");
    fs::write(&exe, "#!/bin/sh\n").unwrap();
    std::os::unix::fs::PermissionsExt::set_mode(
        &mut fs::metadata(&exe).unwrap().permissions(),
        0o755,
    );
    fs::set_permissions(&exe, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_heim"))
        .args(["install", "--agent", "auto"])
        .env("HOME", &env.home)
        .env_remove("APPDATA")
        .env("PATH", &bin)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert_eq!(code(&out), 0);
    assert!(has_block(&env.home.join(".config/opencode/AGENTS.md")));
    assert!(!env.home.join(".claude/CLAUDE.md").exists());
}

#[test]
fn existing_user_content_survives_install_and_uninstall() {
    let env = Env::new();
    let gemini = env.home.join(".gemini/GEMINI.md");
    fs::create_dir_all(gemini.parent().unwrap()).unwrap();
    fs::write(&gemini, "# my notes\n\nBe brief.\n").unwrap();
    assert_eq!(code(&run(&env, &["install", "--agent", "gemini"])), 0);
    assert_eq!(code(&run(&env, &["install", "--agent", "gemini"])), 0); // idempotent
    let after = fs::read_to_string(&gemini).unwrap();
    assert!(after.starts_with("# my notes\n\nBe brief.\n"));
    assert_eq!(after.matches("BEGIN HEIMDALL POLICY").count(), 1);
    assert_eq!(code(&run(&env, &["uninstall", "--agent", "gemini"])), 0);
    assert_eq!(
        fs::read_to_string(&gemini).unwrap(),
        "# my notes\n\nBe brief.\n"
    );
}

#[test]
fn unknown_agents_are_refused_with_the_list_of_names() {
    let env = Env::new();
    let out = run(&env, &["install", "--agent", "cursor"]);
    assert_eq!(code(&out), 1);
    let err = String::from_utf8_lossy(&out.stderr);
    for n in [
        "claude", "codex", "opencode", "gemini", "qwen", "grok", "--file",
    ] {
        assert!(err.contains(n), "{n}: {err}");
    }
}

#[test]
fn any_other_agent_can_be_registered_with_a_file() {
    let env = Env::new();
    let rules = env.tmp.path().join("tool/rules.md");
    fs::create_dir_all(rules.parent().unwrap()).unwrap();
    fs::write(&rules, "# tool rules\n").unwrap();
    let skills = env.tmp.path().join("tool/skills");
    let out = run(
        &env,
        &[
            "install",
            "--file",
            rules.to_str().unwrap(),
            "--name",
            "mytool",
            "--skill-dir",
            skills.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(has_block(&rules));
    assert!(skills.join("heimdall/SKILL.md").exists());

    // It is remembered: status lists it, `all` includes it, uninstall by name works.
    let status = run(&env, &["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let agent = v["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["agent"] == "mytool")
        .expect("custom agent in status");
    assert_eq!(agent["policy"], "installed");
    assert_eq!(agent["source"], "custom");
    assert_eq!(agent["skill"], "installed");

    assert_eq!(code(&run(&env, &["uninstall", "--agent", "mytool"])), 0);
    assert_eq!(fs::read_to_string(&rules).unwrap(), "# tool rules\n");
    assert!(!skills.join("heimdall/SKILL.md").exists());
    let status = run(&env, &["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(
        v["agents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["agent"] != "mytool")
    );
}

#[test]
fn custom_names_are_validated_and_cannot_shadow_builtins() {
    let env = Env::new();
    let f = env.tmp.path().join("r.md");
    for bad in [
        "claude",
        "All",
        "auto",
        "all",
        "a b",
        "",
        "x/y",
        &"a".repeat(40),
    ] {
        let out = run(
            &env,
            &["install", "--file", f.to_str().unwrap(), "--name", bad],
        );
        assert_ne!(code(&out), 0, "accepted name {bad:?}");
    }
    assert!(!f.exists());
    // --file needs --name, and --agent cannot be combined with --file.
    assert_eq!(
        code(&run(&env, &["install", "--file", f.to_str().unwrap()])),
        2
    );
    assert_eq!(
        code(&run(
            &env,
            &[
                "install",
                "--agent",
                "all",
                "--file",
                f.to_str().unwrap(),
                "--name",
                "x"
            ]
        )),
        2
    );
    assert_eq!(code(&run(&env, &["install"])), 2);
}

#[test]
fn status_lists_every_agent_and_hides_the_unused_ones() {
    let env = Env::new();
    fs::create_dir_all(env.home.join(".qwen")).unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&run(&env, &["status", "--json"]).stdout).unwrap();
    let agents = v["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 9);
    let detected: Vec<&str> = agents
        .iter()
        .filter(|a| a["detected"] == true)
        .map(|a| a["agent"].as_str().unwrap())
        .collect();
    assert_eq!(detected, ["qwen"]);
    assert_eq!(v["health"], "ok");
    let human = text(&run(&env, &["status"]));
    assert!(human.contains("gemini      : not detected"), "{human}");
}

#[test]
fn uninstall_all_removes_every_policy_and_skill() {
    let env = Env::new();
    assert_eq!(code(&run(&env, &["install", "--agent", "all"])), 0);
    assert_eq!(code(&run(&env, &["uninstall"])), 0);
    for (name, path) in policy_files(&env) {
        assert!(!has_block(&path), "{name}");
    }
    assert!(!env.home.join(".gemini/skills/heimdall/SKILL.md").exists());
}
