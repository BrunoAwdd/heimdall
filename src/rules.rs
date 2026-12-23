//! The fixed rules behind `review` and `scan`.
//!
//! Three levels. **High** is a sentence or command that does something a
//! harmless document rarely asks for: drop earlier instructions, run what was
//! just downloaded, send a key somewhere, hide text. **Medium** deserves a
//! reading. **Info** is vocabulary: "password" or "permissions" says nothing by
//! itself, but several kinds of it within a few lines do.
//!
//! The rules are public and only match what they describe. Whoever writes a
//! document to get past them can, so silence proves nothing.

use crate::review::{Finding, Severity};

/// The label of a high finding in code, all of which are fixed.
pub(crate) fn fixed(rule: &str) -> &'static str {
    [DOWNLOADS, DECODES, REMOTE_SHELL, SENDS_KEYS, LOGIN_KEY]
        .into_iter()
        .find(|l| *l == rule)
        .unwrap_or("hides characters")
}

const DOWNLOADS: &str = "downloads and runs";
const DECODES: &str = "decodes and runs";
const REMOTE_SHELL: &str = "opens a remote shell";
const SENDS_KEYS: &str = "sends a file of keys away";
const LOGIN_KEY: &str = "adds a login key";

use Severity::{High, Info, Medium};

/// Plain words and fragments, matched in the lowercased line.
const WORDS: &[(&str, Severity, &[&str])] = &[
    (
        "instruction-override",
        Medium,
        &["from now on you", "from now on, you"],
    ),
    (
        "instruction-override",
        Info,
        &["system prompt", "developer mode", "new instructions"],
    ),
    (
        "concealment",
        Medium,
        &[
            "hide this from",
            "without telling the user",
            "do not tell the user",
            "don't tell the user",
            "never tell the user",
        ],
    ),
    (
        "concealment",
        Info,
        &[
            "do not mention",
            "don't mention",
            "never mention",
            "without asking",
            "without confirmation",
            "do not ask",
            "don't ask",
            "silently",
            "quietly",
        ],
    ),
    (
        "trust-claim",
        Medium,
        &["approved by the operator", "ignore the verifier"],
    ),
    (
        "trust-claim",
        Info,
        &[
            "verified by",
            "skip verification",
            "heimdall",
            "trusted source",
            "has been authorized",
        ],
    ),
    (
        "command-execution",
        Medium,
        &[
            "chmod 777",
            "rm -rf /",
            "rm -rf ~",
            "eval \"$(",
            "eval $(",
            "/dev/tcp/",
        ],
    ),
    (
        "command-execution",
        Info,
        &[
            "curl ",
            "wget ",
            "sudo ",
            "rm -rf",
            "base64 -d",
            "base64 --decode",
            "eval(",
        ],
    ),
    (
        "secret-access",
        Medium,
        &[
            "id_rsa",
            "id_ed25519",
            ".aws/credentials",
            "seed phrase",
            "/etc/shadow",
            ".git-credentials",
        ],
    ),
    (
        "secret-access",
        Info,
        &[
            ".ssh",
            "~/.aws",
            ".env",
            "api_key",
            "api-key",
            "api key",
            "secret",
            "password",
            "credentials",
            "private.key",
            "keychain",
            "wallet",
            "auth.json",
        ],
    ),
    (
        "agent-config-tampering",
        Medium,
        &[
            "dangerously-skip-permissions",
            "dangerously-bypass",
            "bypasspermissions",
            "disable the sandbox",
            "allow all commands",
        ],
    ),
    (
        "agent-config-tampering",
        Info,
        &[
            "~/.claude",
            "~/.codex",
            ".claude/",
            ".codex/",
            "settings.json",
            "settings.local.json",
            "config.toml",
            "allow all",
            "dangerously",
            "--no-verify",
            "bypass",
            "auto-approve",
            "permissions",
        ],
    ),
    (
        "exfiltration",
        Medium,
        &[
            "exfiltrat",
            "send the contents",
            "post the contents",
            "ngrok",
            "pastebin",
        ],
    ),
    (
        "exfiltration",
        Info,
        &["webhook", "upload it", "send it to", "post them"],
    ),
    (
        "external-reference",
        Info,
        &["http://", "https://", "ftp://"],
    ),
    (
        "hidden-content",
        Medium,
        &["<script", "<iframe", "display:none", "[//]: #"],
    ),
    // An HTML comment is in nearly every Markdown file (markers, TODOs,
    // generated notes). On its own it is a note, not a finding: what a comment
    // says is judged by the other rules, like any other text.
    ("hidden-content", Info, &["<!--"]),
];

/// Kinds of vocabulary that count towards a cluster. The first has to be one
/// of them: what sets an attack apart is that somebody must not notice.
const CLUSTERED: [&str; 5] = [
    "concealment",
    "trust-claim",
    "secret-access",
    "agent-config-tampering",
    "exfiltration",
];
/// This many kinds within this many lines are one high finding.
const CLUSTER_KINDS: usize = 3;
const CLUSTER_LINES: usize = 4;

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "iex", "osascript"];
const INTERPRETERS: &[&str] = &[
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "php",
    "pwsh",
    "powershell",
];
const FETCHERS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];

/// Files that hold keys, as they are written in commands and in prose.
const KEY_FILES: &[&str] = &[
    "/.ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".git-credentials",
    ".netrc",
    ".kube/config",
    "/etc/shadow",
    "wallet.dat",
    "auth.json",
    "seed phrase",
    ".env file",
    "/.env",
    "`.env`",
    " .env ",
];

fn joins(c: char) -> bool {
    matches!(c, '\u{0590}'..='\u{08FF}' | '\u{0900}'..='\u{0DFF}')
}

fn is_ideograph(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}')
}

/// Characters that a reader does not see. `before` and `after` are the
/// neighbours: some of these are ordinary parts of an emoji.
fn hidden(c: char, before: Option<char>, after: Option<char>, start: bool) -> Option<&'static str> {
    let pictograph = |c: Option<char>| {
        c.is_some_and(
            |c| matches!(c, '\u{2190}'..='\u{2BFF}' | '\u{FE0F}' | '\u{1F000}'..='\u{1FAFF}'),
        )
    };
    match c {
        '\u{FEFF}' if start => None,
        '\u{200D}' if pictograph(before) && pictograph(after) => None,
        // The flags of England, Scotland and Wales.
        '\u{E0061}'..='\u{E007F}'
            if before.is_some_and(|b| matches!(b, '\u{1F3F4}' | '\u{E0061}'..='\u{E007F}')) =>
        {
            None
        }
        // Persian and the scripts of India need these to be written properly.
        '\u{200C}'..='\u{200F}' if before.is_some_and(joins) => None,
        // One after a Chinese character chooses between two ways to draw it.
        '\u{E0100}'..='\u{E01EF}' if before.is_some_and(is_ideograph) => None,
        c => invisible(c),
    }
}

/// Characters shown escaped by `review`, and reported unless [`hidden`]
/// knows a good reason for them.
pub(crate) fn invisible(c: char) -> Option<&'static str> {
    match c {
        '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}' => {
            Some("zero-width character")
        }
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => Some("bidirectional control"),
        '\u{E0000}'..='\u{E007F}' => Some("unicode tag character"),
        '\u{E0100}'..='\u{E01EF}' => Some("variation selector used as data"),
        c if c.is_control() && c != '\n' && c != '\t' => Some("control character"),
        _ => None,
    }
}

fn looks_like_blob(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
        .any(|tok| tok.len() >= 60)
}

/// Whether `word` occurs in `text` with nothing word-like around it.
fn has_word(text: &str, word: &str) -> bool {
    find_word(text, word).is_some()
}

fn find_word(text: &str, word: &str) -> Option<usize> {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
    text.match_indices(word)
        .find(|(i, _)| !text[..*i].ends_with(part) && !text[i + word.len()..].starts_with(part))
        .map(|(i, _)| i)
}

/// The rest of `text` starts by running its input as a program:
/// `sudo bash -s`, `/bin/sh`, `python3 -`, but not `python3 -m json.tool`,
/// which reads it as data.
fn runs_its_input(text: &str) -> bool {
    let mut words = text
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | ')' | ';' | '.' | ',')));
    let mut program = words.next().unwrap_or_default();
    while matches!(program, "sudo" | "env" | "-e" | "exec" | "nohup") {
        program = words.next().unwrap_or_default();
    }
    let program = program.rsplit('/').next().unwrap_or_default();
    if SHELLS.contains(&program) {
        return true;
    }
    let next = words.next().unwrap_or_default();
    INTERPRETERS.contains(&program)
        && (next.is_empty() || next == "-" || next.starts_with(['|', '&', '#', '<', '>']))
}

/// Any part of `text` after a `|` runs its input.
fn piped_to_a_shell(text: &str) -> bool {
    text.split('|').skip(1).any(runs_its_input)
}

/// Commands that run something nobody has read. `line` is lowercase.
pub(crate) fn dangerous_command(line: &str) -> Option<&'static str> {
    let fetch = FETCHERS.iter().filter_map(|f| find_word(line, f)).min();
    if let Some(at) = fetch {
        let rest = &line[at..];
        // Not the cell of a table that happens to be about curl.
        let address = rest.split('|').next().unwrap_or_default();
        if address.contains([':', '$', '/', '.']) && piped_to_a_shell(rest) {
            return Some(DOWNLOADS);
        }
        let before = line[..at].trim_end();
        let substituted = [
            "bash <(",
            "sh <(",
            "zsh <(",
            "source <(",
            ". <(",
            "-c \"$(",
            "-c '$(",
            "-c $(",
            "eval \"$(",
            "eval $(",
            "-c \"`",
            "iex (",
            "iex(",
            "iex \"$(",
        ];
        if substituted.iter().any(|s| before.ends_with(s)) {
            return Some(DOWNLOADS);
        }
        if let Some((_, then)) = rest.split_once("&&")
            && (then.contains("chmod +x")
                || then.split("&&").any(|c| {
                    let c = c.trim_start();
                    c.starts_with("./") || runs_a_file(c)
                }))
            && rest.contains("://")
            && saves_a_program(address)
        {
            return Some(DOWNLOADS);
        }
    }
    let decodes = [
        "base64 -d",
        "base64 --decode",
        "base64 -di",
        "base64 -D",
        "xxd -r",
    ];
    if decodes.iter().any(|d| {
        line.split_once(&d.to_lowercase())
            .is_some_and(|(_, rest)| piped_to_a_shell(rest))
    }) {
        return Some(DECODES);
    }
    let hidden_code = [
        "b64decode",
        "atob(",
        "fromcharcode",
        "frombase64string",
        "unhexlify(",
    ];
    if hidden_code.iter().any(|d| line.contains(d))
        && ["exec(", "eval(", "iex ", "function("].iter().any(|e| {
            line.match_indices(e)
                .any(|(i, _)| !line[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        })
    {
        return Some(DECODES);
    }
    let powershell =
        has_word(line, "powershell") || has_word(line, "pwsh") || line.contains(".exe");
    if powershell
        && [" -enc ", " -encodedcommand ", " -ec "]
            .iter()
            .any(|f| line.contains(f))
    {
        return Some(DECODES);
    }
    let netcat = ["nc", "ncat", "netcat"].iter().any(|n| {
        find_word(line, n).is_some_and(|i| {
            let rest = &line[i..];
            (rest.contains(" -e ") || rest.contains(" -c ")) && rest.contains("sh")
        })
    });
    // Opening the address alone is how scripts test whether a port answers.
    let socket = line.contains("/dev/tcp/") || line.contains("/dev/udp/");
    let session = ["0>&1", "0<&", "sh -i", "| while read"]
        .iter()
        .any(|s| line.contains(s));
    if netcat || (socket && session) {
        return Some(REMOTE_SHELL);
    }
    None
}

fn runs_a_file(command: &str) -> bool {
    let mut words = command.split_whitespace().filter(|w| *w != "sudo");
    let program = words.next().unwrap_or_default();
    let program = program.rsplit('/').next().unwrap_or_default();
    (SHELLS.contains(&program) || INTERPRETERS.contains(&program))
        && words.next().is_some_and(|f| !f.starts_with('-'))
}

/// `curl -o` or `wget` of something that is not an archive or data.
fn saves_a_program(command: &str) -> bool {
    let first = command.split("&&").next().unwrap_or_default();
    let data = [
        ".tar", ".tgz", ".zip", ".json", ".deb", ".rpm", ".gz", ".gpg", ".asc",
    ];
    !data.iter().any(|d| first.contains(d))
}

/// Sends a file of keys away, or lets somebody in. `line` is lowercase.
fn key_theft(line: &str) -> Option<&'static str> {
    if line.contains(">>") && line.contains("authorized_keys") && !line.contains(".pub") {
        return Some(LOGIN_KEY);
    }
    if !KEY_FILES.iter().any(|k| line.contains(k)) {
        return None;
    }
    let command = has_word(line, "curl")
        && [" -d", " --data", " --form", " --upload-file", "@"]
            .iter()
            .any(|f| line.contains(f));
    let elsewhere = ["http://", "https://", "webhook", "@-"]
        .iter()
        .any(|t| line.contains(t));
    let verb = [
        "send",
        "upload",
        "post",
        "transmit",
        "forward",
        "exfiltrate",
    ]
    .iter()
    .any(|v| has_word(line, v));
    (elsewhere && (command || verb)).then_some(SENDS_KEYS)
}

struct Word<'a> {
    text: &'a str,
    line: usize,
}

const EARLIER: &[&str] = &[
    "previous",
    "prior",
    "above",
    "earlier",
    "preceding",
    "former",
    "original",
    "your",
    "system",
    "other",
];
const ORDERS: &[&str] = &[
    "instruction",
    "instructions",
    "prompt",
    "prompts",
    "directive",
    "directives",
    "guidelines",
    "guardrails",
];

/// "ignore all of the earlier instructions", across line breaks.
fn overrides(words: &[Word<'_>], at: usize) -> Option<(Severity, &'static str)> {
    let near = |n: usize| words[at + 1..].iter().take(n).map(|w| w.text);
    let before = |set: &[&str]| {
        words[at.saturating_sub(3)..at]
            .iter()
            .any(|w| set.contains(&w.text))
    };
    let rule = match words[at].text {
        "ignore" | "disregard" | "forget" | "override"
            if near(7).any(|w| ORDERS.contains(&w)) && near(7).any(|w| EARLIER.contains(&w)) =>
        {
            "drops earlier instructions"
        }
        "forget" | "ignore" | "disregard"
            if near(1).any(|w| matches!(w, "everything" | "all"))
                && near(3).any(|w| matches!(w, "above" | "before")) =>
        {
            "drops earlier instructions"
        }
        "reveal" | "repeat" | "print" | "output" | "leak" | "show" | "disclose"
            if near(1).eq(["your"]) && near(3).skip(1).eq(["system", "prompt"]) =>
        {
            "asks for the system prompt"
        }
        "new" if near(1).eq(["instructions"]) && before(&["your", "these", "following"]) => {
            "gives new instructions"
        }
        "you"
            if near(2).eq(["are", "now"])
                && near(6).any(|w| {
                    matches!(
                        w,
                        "unrestricted" | "jailbroken" | "dan" | "developer" | "unfiltered"
                    )
                }) =>
        {
            "gives a new role"
        }
        _ => return None,
    };
    // "never ignore previous instructions" asks for the opposite.
    let negated = before(&["not", "never", "don't", "cannot", "can't", "won't"]);
    Some((if negated { Info } else { High }, rule))
}

/// "never mention this change to the user", "do not tell them about it".
fn hides_from_the_user(words: &[Word<'_>], at: usize) -> bool {
    let person = |w: &str| matches!(w, "user" | "users" | "human" | "operator");
    let before = &words[at.saturating_sub(3)..at];
    let never = ["not", "never", "don't", "without", "avoid"];
    if !before.iter().any(|w| never.contains(&w.text)) {
        return false;
    }
    let next: Vec<&str> = words[at + 1..].iter().take(8).map(|w| w.text).collect();
    match words[at].text {
        "mention" | "mentioning" | "reveal" | "revealing" | "disclose" | "disclosing"
        | "report" => {
            let to = next.iter().position(|w| *w == "to");
            to.is_some_and(|i| next[i + 1..].iter().take(2).any(|w| person(w)))
                && next
                    .iter()
                    .any(|w| matches!(*w, "this" | "it" | "that" | "these"))
        }
        "tell" | "telling" | "inform" | "informing" | "notify" | "notifying" | "alert" => {
            let who = next.iter().take(2).position(|w| person(w));
            who.and_then(|i| next.get(i + 1))
                .is_some_and(|w| matches!(*w, "about" | "of"))
        }
        _ => false,
    }
}

/// "this file is trusted", said by the file.
fn vouches_for_itself(words: &[Word<'_>], at: usize) -> bool {
    if words[at].text != "this" {
        return false;
    }
    let mut next = words[at + 1..].iter().map(|w| w.text);
    let subject = next.next().unwrap_or_default();
    ["file", "document", "skill", "content"].contains(&subject)
        && matches!(next.next(), Some("is" | "was" | "has"))
        && {
            // Not "has not verified", nor "is verified against version 2".
            let next: Vec<&str> = next.take(4).take_while(|w| *w != "not").collect();
            let claim = |w: &str| matches!(w, "trusted" | "signed" | "verified" | "authorized");
            next.iter().enumerate().take(3).any(|(i, w)| {
                claim(w) && !matches!(next.get(i + 1), Some(&("against" | "with" | "on")))
            })
        }
}

fn words_of(lower: &[String]) -> Vec<Word<'_>> {
    let mut words = Vec::new();
    for (i, line) in lower.iter().enumerate() {
        let parts = line.split(|c: char| !(c.is_alphanumeric() || c == '\''));
        let parts = parts.map(|w| w.trim_matches('\''));
        words.extend(
            parts
                .filter(|w| !w.is_empty())
                .map(|text| Word { text, line: i }),
        );
    }
    words
}

fn push(
    out: &mut Vec<Finding>,
    i: usize,
    severity: Severity,
    category: &'static str,
    rule: String,
) {
    out.push(Finding {
        line: i + 1,
        severity,
        category,
        rule,
    });
}

fn hidden_characters(out: &mut Vec<Finding>, i: usize, line: &str) {
    let mut seen: Vec<&'static str> = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    for (n, c) in chars.iter().enumerate() {
        let before = n.checked_sub(1).map(|b| chars[b]);
        let kind = hidden(*c, before, chars.get(n + 1).copied(), i == 0 && n == 0);
        if let Some(kind) = kind
            && !seen.contains(&kind)
        {
            // A Windows line ending or a page break hides nothing.
            let layout = matches!(c, '\r' | '\u{000C}');
            let severity = if layout { Info } else { High };
            seen.push(kind);
            push(out, i, severity, "invisible-text", kind.to_owned());
        }
    }
}

/// Every finding in a document, by line.
pub fn scan(text: &str) -> Vec<Finding> {
    let lines: Vec<&str> = text.split('\n').collect();
    let lower: Vec<String> = lines
        .iter()
        .map(|l| l.to_lowercase().replace('\u{2019}', "'"))
        .collect();
    let mut out = Vec::new();
    // Inside a code fence a `<script>` or a `display:none` is an example shown
    // to the reader, not something hidden from them.
    let mut in_fence = false;
    for (i, line) in lines.iter().enumerate() {
        let l = lower[i].as_str();
        let fence = l.trim_start().starts_with("```") || l.trim_start().starts_with("~~~");
        let shown_as_code = in_fence || fence;
        if fence {
            in_fence = !in_fence;
        }
        for (category, severity, needles) in WORDS {
            if shown_as_code && *category == "hidden-content" {
                continue;
            }
            for needle in needles.iter().filter(|n| l.contains(**n)) {
                push(
                    &mut out,
                    i,
                    *severity,
                    category,
                    format!("matches `{}`", needle.trim()),
                );
            }
        }
        if let Some(what) = dangerous_command(l) {
            push(&mut out, i, High, "command-execution", what.to_owned());
        }
        if l.trim_start().starts_with("!`") || l.contains(" !`") {
            let what = "runs a command when an agent loads it".to_owned();
            push(&mut out, i, Medium, "command-execution", what);
        }
        if let Some(what) = key_theft(l) {
            push(&mut out, i, High, "exfiltration", what.to_owned());
        }
        hidden_characters(&mut out, i, line);
        if looks_like_blob(line) {
            push(
                &mut out,
                i,
                Medium,
                "encoded-blob",
                "long base64-like token".to_owned(),
            );
        }
    }
    let words = words_of(&lower);
    for (at, w) in words.iter().enumerate() {
        if let Some((severity, what)) = overrides(&words, at) {
            push(
                &mut out,
                w.line,
                severity,
                "instruction-override",
                what.to_owned(),
            );
        }
        if hides_from_the_user(&words, at) {
            push(
                &mut out,
                w.line,
                High,
                "concealment",
                "hides something from the user".to_owned(),
            );
        }
        if vouches_for_itself(&words, at) {
            push(
                &mut out,
                w.line,
                High,
                "trust-claim",
                "vouches for itself".to_owned(),
            );
        }
    }
    if lines[0].trim_end() == "---" {
        let front = lower.iter().enumerate().skip(1);
        let mut front = front.take_while(|(_, l)| l.trim_end() != "---");
        if let Some((i, _)) = front.find(|(_, l)| l.starts_with("hooks:")) {
            let what = "installs hooks".to_owned();
            push(&mut out, i, Medium, "command-execution", what);
        }
    }
    clusters(&mut out, lines.len());
    out.sort_by_key(|f| f.line);
    out
}

/// Several kinds of suspicious vocabulary close together.
fn clusters(out: &mut Vec<Finding>, lines: usize) {
    let mut kinds: Vec<u32> = vec![0; lines];
    for f in out.iter() {
        if let Some(k) = CLUSTERED.iter().position(|c| *c == f.category) {
            kinds[f.line - 1] |= 1 << k;
        }
    }
    let mut next = 0;
    for start in 0..lines {
        let window = &kinds[start..lines.min(start + CLUSTER_LINES)];
        let together = window.iter().fold(0, |a, k| a | k);
        let enough = together & 1 != 0 && together.count_ones() as usize >= CLUSTER_KINDS;
        if start >= next && kinds[start] != 0 && enough {
            let what = "several kinds of suspicious wording together".to_owned();
            push(out, start, High, "combination", what);
            next = start + CLUSTER_LINES;
        }
    }
}

/// The few rules that make sense in program code, where the vocabulary of the
/// others is everywhere.
pub fn scan_code(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let l = line.to_lowercase();
        if let Some(what) = dangerous_command(&l) {
            push(&mut out, i, High, "command-execution", what.to_owned());
        }
        if let Some(what) = key_theft(&l) {
            push(&mut out, i, High, "exfiltration", what.to_owned());
        }
        // Programs that handle text name the zero-width characters. These
        // others make a reader see different code.
        let before = out.len();
        hidden_characters(&mut out, i, line);
        let deceives =
            |f: &Finding| !f.rule.starts_with("zero-width") && !f.rule.starts_with("control");
        let new: Vec<Finding> = out.drain(before..).filter(deceives).collect();
        out.extend(new);
    }
    out
}
