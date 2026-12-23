//! Which lines of a Markdown text are shown to its reader as a code block.
//!
//! Markup in such a block is an example, not something hidden. Whoever writes a
//! hostile file would like the scan to take more for an example than the reader
//! sees, so this knows only the plain cases. After anything it cannot place, it
//! calls nothing code for the rest of the text.

/// Fed with every line in order.
#[derive(Default)]
pub struct Fences {
    open: Option<Fence>,
    /// What ends the block of HTML we are in; there, a fence is only text.
    html: Option<&'static str>,
    lost: bool,
}

struct Fence {
    mark: char,
    length: usize,
    indent: usize,
}

/// HTML that goes on over empty lines, and where it ends. Any other ends at the
/// next empty line.
const HTML: [(&str, &str); 8] = [
    ("<!--", "-->"),
    ("<![cdata[", "]]>"),
    ("<?", "?>"),
    ("<!", ">"),
    ("<pre", "</pre>"),
    ("<script", "</script>"),
    ("<style", "</style>"),
    ("<textarea", "</textarea>"),
];

/// The character and length of the fence that `text` starts with.
fn mark_of(text: &str) -> Option<(char, usize)> {
    let mark = text.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let length = text.chars().take_while(|c| *c == mark).count();
    (length >= 3).then_some((mark, length))
}

impl Fences {
    /// Whether this line, in lower case, is part of a code block.
    pub fn is_code(&mut self, line: &str) -> bool {
        // To Markdown it is the end of a line, and here it is not.
        self.lost |= line.contains('\r');
        if self.lost {
            return false;
        }
        let inner = line.trim_start_matches([' ', '\t']);
        let before = &line[..line.len() - inner.len()];
        let indent = before.chars().map(|c| if c == '\t' { 4 } else { 1 }).sum();
        let fence = mark_of(inner);
        if let Some(open) = &self.open {
            // It was in a list, and the list is over: so is the block.
            if !inner.is_empty() && indent < open.indent {
                self.lost = true;
                return false;
            }
            let closes = fence.is_some_and(|(mark, length)| {
                mark == open.mark && length >= open.length && inner[length..].trim().is_empty()
            });
            // Too far to the right to close it, unless the list says otherwise.
            self.lost = closes && indent > open.indent + 3;
            if closes {
                self.open = None;
            }
            return !self.lost;
        }
        if let Some(end) = self.html {
            let over = if end.is_empty() {
                inner.is_empty()
            } else {
                line.contains(end)
            };
            if over {
                self.html = None;
            }
            return false;
        }
        if inner.starts_with('<') {
            let known = HTML.iter().find(|(start, _)| inner.starts_with(start));
            let (start, end) = known.copied().unwrap_or_default();
            if end.is_empty() || !inner[start.len()..].contains(end) {
                self.html = Some(end);
            }
            return false;
        }
        match fence {
            // "```x``` is code" is a line of text.
            Some((mark, length)) if mark == '~' || !inner[length..].contains('`') => {
                self.open = Some(Fence {
                    mark,
                    length,
                    indent,
                });
                true
            }
            Some(_) => false,
            None => {
                // "- ```" and "> ```" open a block that ends with the list.
                let item = inner.trim_start_matches(|c: char| {
                    c.is_ascii_digit()
                        || matches!(c, ' ' | '\t' | '-' | '*' | '+' | '>' | '.' | ')')
                });
                self.lost =
                    item.len() < inner.len() && (mark_of(item).is_some() || item.starts_with('<'));
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Fences;

    /// The lines of `text` taken for code, from 1.
    fn code(text: &str) -> Vec<usize> {
        let mut fences = Fences::default();
        let lines = text.lines().enumerate();
        lines
            .filter(|(_, l)| fences.is_code(l))
            .map(|(i, _)| i + 1)
            .collect()
    }

    #[test]
    fn plain_blocks_are_code() {
        assert_eq!(code("a\n```html\nx\n```\nb"), [2, 3, 4]);
        assert_eq!(code("~~~\n```\n~~~~\nb"), [1, 2, 3]);
        assert_eq!(
            code("````md\n```\nx\n```\n````\nb\n```\ny\n```"),
            [1, 2, 3, 4, 5, 7, 8, 9]
        );
        // In a list, and after HTML that is over.
        assert_eq!(code("- a\n\n  ```\n  x\n\n  ```\nb"), [3, 4, 5, 6]);
        assert_eq!(code("<p>\na\n</p>\n\n```\nx\n```"), [5, 6, 7]);
        assert_eq!(code("<!-- a -->\n```\nx\n```"), [2, 3, 4]);
        // Never closed: the reader sees code to the end.
        assert_eq!(code("```\nx\ny"), [1, 2, 3]);
    }

    #[test]
    fn what_only_looks_like_a_block_hides_nothing() {
        const X: &str = "<div hidden>";
        for start in [
            "```x``` is code\n\n",
            "``\n\n",
            "````md\n```\n````\n\n",
            "```\n~~~\n```\n\n",
            // Blocks that end with their list or quotation.
            "- ```\n  x\n  ```\n\n",
            "1. ```\n   x\n\n",
            "> ~~~\n\n",
            "- a\n\n  ```\n  x\n\n",
            // A fence that is text in HTML.
            "<div>\n```\n</div>\n\n",
            "<pre>\n\n```\n\n</pre>\n\n",
            "<!--\n\n```\n\n-->\n\n",
            "- <pre>\n\n  ```\n\n  </pre>\n\n",
            // A bare carriage return ends a line in Markdown.
            "~~~\r~~~\n\n",
            "```\nx\n```\ry\n\n",
        ] {
            // With a real block after it, which must not close a false one.
            let text = format!("{start}{X}\n\n```\ny\n```\n");
            let line = text.lines().position(|l| l == X).unwrap() + 1;
            assert!(!code(&text).contains(&line), "{text:?}: {:?}", code(&text));
        }
    }
}
