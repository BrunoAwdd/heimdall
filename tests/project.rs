//! `heim install --project`: the policy in one repository.

mod common;

use std::fs;

use common::*;

const CURSOR: &str = ".cursor/rules/heimdall.mdc";
const COPILOT: &str = ".github/copilot-instructions.md";

#[test]
fn it_goes_in_and_out_and_keeps_what_is_there() {
    // No key and no store: whoever clones the repository can do it.
    let env = Env::uninitialized();
    let ours = "Use tabs.\n";
    let copilot = env.doc(COPILOT, ours);
    for expected in ["created", "unchanged"] {
        let o = heim(&env, &["install", "--project", "."]);
        assert_eq!(code(&o), 0, "{}", out(&o));
        assert!(out(&o).contains(expected), "{}", out(&o));
    }
    let rule = fs::read_to_string(env.work.join(CURSOR)).unwrap();
    assert!(rule.starts_with("---\n") && rule.contains("\nalwaysApply: true\n---\n"));
    for file in [CURSOR, COPILOT] {
        let text = fs::read_to_string(env.work.join(file)).unwrap();
        assert!(text.contains("heim verify"), "{file}");
    }
    assert!(fs::read_to_string(&copilot).unwrap().starts_with(ours));

    assert_eq!(code(&heim(&env, &["uninstall", "--project", "."])), 0);
    assert!(!env.work.join(CURSOR).exists());
    assert_eq!(fs::read_to_string(copilot).unwrap(), ours);
}

#[test]
fn one_agent_or_an_error() {
    let env = Env::uninitialized();
    let args = ["install", "--project", ".", "--agent"];
    assert_eq!(code(&heim(&env, &[&args[..], &["cursor"]].concat())), 0);
    assert!(env.work.join(CURSOR).exists() && !env.work.join(COPILOT).exists());
    assert_eq!(code(&heim(&env, &[&args[..], &["claude"]].concat())), 1);

    // A rule of that name that is somebody else's.
    env.doc(CURSOR, "---\nalwaysApply: false\n---\nMine.\n");
    assert_eq!(code(&heim(&env, &["install", "--project", "."])), 1);
    // Nothing without a target, and not two kinds of it.
    assert_eq!(code(&heim(&env, &["install"])), 2);
    let two = ["install", "--project", ".", "--file", "x", "--name", "y"];
    assert_eq!(code(&heim(&env, &two)), 2);
}

#[cfg(unix)]
#[test]
fn it_does_not_write_through_a_link() {
    let env = Env::uninitialized();
    let outside = env.tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, env.work.join(".github")).unwrap();
    let args = ["install", "--project", ".", "--agent", "copilot"];
    let o = heim(&env, &args);
    assert_eq!(code(&o), 1);
    assert!(out(&o).contains("symbolic link"));
    assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
}
