//! The lines that differ between two texts, safe to print: whatever could act
//! on a terminal or hide in it is escaped.

/// Beyond this many lines on a side, what differs is not aligned.
const MAX_ALIGNED: usize = 3_000;
const CONTEXT: usize = 2;
const MAX_WIDTH: usize = 400;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Both,
    Old,
    New,
}

fn shown(line: &str) -> String {
    let mut out = String::new();
    for c in line.chars().take(MAX_WIDTH) {
        match c {
            '\t' | '"' | '\'' | '\\' => out.push(c),
            _ => out.extend(c.escape_debug()),
        }
    }
    if line.chars().count() > MAX_WIDTH {
        out.push_str("...");
    }
    out
}

/// Which lines were kept, taken out and put in, in the order of the texts.
fn align<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<(Side, &'a str)> {
    let same = |a: &&str, b: &&str| a == b;
    let head = old.iter().zip(new).take_while(|(a, b)| same(a, b)).count();
    let (old_rest, new_rest) = (&old[head..], &new[head..]);
    let tail = old_rest
        .iter()
        .rev()
        .zip(new_rest.iter().rev())
        .take_while(|(a, b)| same(a, b))
        .count();
    let a = &old_rest[..old_rest.len() - tail];
    let b = &new_rest[..new_rest.len() - tail];
    let mut out: Vec<(Side, &str)> = old[..head].iter().map(|l| (Side::Both, *l)).collect();
    if a.len() > MAX_ALIGNED || b.len() > MAX_ALIGNED {
        out.extend(a.iter().map(|l| (Side::Old, *l)));
        out.extend(b.iter().map(|l| (Side::New, *l)));
    } else {
        // Longest common subsequence of `a[i..]` and `b[j..]`.
        let width = b.len() + 1;
        let mut longest = vec![0u16; (a.len() + 1) * width];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                longest[i * width + j] = match a[i] == b[j] {
                    true => longest[(i + 1) * width + j + 1] + 1,
                    false => longest[(i + 1) * width + j].max(longest[i * width + j + 1]),
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < a.len() || j < b.len() {
            if i < a.len() && j < b.len() && a[i] == b[j] {
                out.push((Side::Both, a[i]));
                (i, j) = (i + 1, j + 1);
            } else if j == b.len()
                || (i < a.len() && longest[(i + 1) * width + j] >= longest[i * width + j + 1])
            {
                out.push((Side::Old, a[i]));
                i += 1;
            } else {
                out.push((Side::New, b[j]));
                j += 1;
            }
        }
    }
    out.extend(old[old.len() - tail..].iter().map(|l| (Side::Both, *l)));
    out
}

/// The differences with a little of what is around them, at most `max` lines.
pub fn lines(old: &str, new: &str, max: usize) -> Vec<String> {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.split('\n').collect(), new.split('\n').collect());
    let all = align(&a, &b);
    let mut out = Vec::new();
    let mut last = None;
    let (mut in_new, mut hidden) = (0, 0);
    for (i, (side, line)) in all.iter().enumerate() {
        in_new += usize::from(*side != Side::Old);
        let around = &all[i.saturating_sub(CONTEXT)..all.len().min(i + CONTEXT + 1)];
        if around.iter().all(|(s, _)| *s == Side::Both) {
            continue;
        }
        if out.len() >= max {
            hidden += usize::from(*side != Side::Both);
            continue;
        }
        if last.is_none_or(|l| l + 1 != i) {
            out.push(format!("@@ line {} @@", in_new.max(1)));
        }
        last = Some(i);
        let mark = match side {
            Side::Both => ' ',
            Side::Old => '-',
            Side::New => '+',
        };
        out.push(format!("{mark} {}", shown(line)));
    }
    if hidden > 0 {
        out.push(format!("... and {hidden} more line(s) that differ"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_shows_what_differs_and_a_little_around_it() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
        assert!(lines(old, old, 100).is_empty());
        let apart = lines(old, "one\n2\n3\n4\n5\n6\n7\n8\nnine\n", 100);
        assert_eq!(apart.iter().filter(|l| l.starts_with("@@")).count(), 2);
        let new = "1\n2\n3\n4\nfive\n6\n7\n8\n9\nten\n";
        let expected = [
            "@@ line 3 @@",
            "  3",
            "  4",
            "- 5",
            "+ five",
            "  6",
            "  7",
            "  8",
            "  9",
            "+ ten",
            "  ",
        ];
        assert_eq!(lines(old, new, 100), expected);
        assert_eq!(lines("", "a", 100), ["@@ line 1 @@", "- ", "+ a"]);
        let cut = lines(old, new, 5);
        assert_eq!(cut.last().unwrap(), "... and 1 more line(s) that differ");
    }

    #[test]
    fn nothing_can_hide_in_a_line() {
        let shown = lines("a", "a\u{1b}[2Kb\u{202e}\u{200b}\r \"ok\"", 9).join("\n");
        assert!(
            shown.contains(r#"+ a\u{1b}[2Kb\u{202e}\u{200b}\r "ok""#),
            "{shown}"
        );
        // Too large to align: still complete.
        let many: String = (0..MAX_ALIGNED + 9).map(|i| format!("{i}\n")).collect();
        let all = lines(&many, &many.replace('\n', "x\n"), usize::MAX);
        assert_eq!(all.len(), 2 * (MAX_ALIGNED + 9) + 2);
    }
}
