//! Text of a stranger that is shown among words of our own.

/// Whether a character is not seen itself but changes how the text around it reads: it moves the direction, or makes two
/// texts look the same that are not. The joiners U+200C and U+200D stay, because Persian, Indic scripts and emoji need them.
pub const fn misleads(c: char) -> bool {
    matches!(
        c,
        '\u{61c}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// The first line of a text, cut to length, without the characters that would move or reorder what is shown around it.
/// `None` when nothing is left.
pub fn line(text: &str, max_chars: usize) -> Option<String> {
    let line: String = text
        .trim_start()
        .lines()
        .next()?
        .chars()
        .filter(|c| !c.is_control() && !misleads(*c))
        .take(max_chars)
        .collect();
    let line = line.trim();
    (!line.is_empty()).then(|| line.to_owned())
}

/// The whole text with the characters written out that nobody would see, for where somebody decides by it.
pub fn spelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || misleads(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The text as Markdown that shows it as it is: no link, picture, heading or HTML comes of it.
pub fn escape_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '+' | '-' | '!' | '|' | '~' | '&' | '$' | '@'
            // Without these two an address stays text as well.
            | ':' | '.'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_shows_nothing_that_reorders_or_hides() {
        assert_eq!(
            line(" De\u{202e}pl\u{200b}oy\u{1b}?\u{feff} \nmore", 80).as_deref(),
            Some("Deploy?")
        );
        assert_eq!(line("abcdef", 3).as_deref(), Some("abc"));
        assert_eq!(
            line("می\u{200c}خواهم", 80).as_deref(),
            Some("می\u{200c}خواهم")
        );
        for empty in ["", " \n ", "\u{200b}\u{2066}"] {
            assert_eq!(line(empty, 80), None, "{empty:?}");
        }
    }

    #[test]
    fn what_nobody_would_see_is_written_out() {
        assert_eq!(spelled("a\nb\u{202e}c\u{1b} é"), r"a\nb\u{202e}c\u{1b} é");
    }

    #[test]
    fn markdown_of_a_stranger_stays_text() {
        assert_eq!(
            escape_markdown("![x](https://a.example) <b> é"),
            r"\!\[x\]\(https\://a\.example\) \<b\> é"
        );
    }
}
