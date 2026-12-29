//! Markdown a job wrote, as HTML that is safe in the controller's own pages.
//!
//! The parser only names what it found; every tag and attribute here is one of ours, and every character of the text is
//! escaped. So HTML in the text shows as text, a picture becomes a link, and a link is one only to http or https.

use std::fmt::Write;

use pulldown_cmark::{Alignment, Event, HeadingLevel, Options, Parser, Tag};
use url::Url;

/// Elements inside each other; deeper ones keep their text and lose their tag. A browser stops at a depth too, and
/// closes what is open by its own rules.
const MAX_DEPTH: usize = 24;
const CUT: &str = "<p><em>The rest is not shown: as a page this summary is too long.</em></p>";

/// `text` as HTML of about `max` bytes: past them it ends, says so, and every element is closed.
pub(crate) fn html(text: &str, max: usize) -> String {
    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut page = Page {
        out: String::with_capacity(text.len() + text.len() / 4),
        open: Vec::new(),
        columns: Vec::new(),
        column: 0,
        in_head: false,
        anchors: 0,
        raw: None,
    };
    for event in Parser::new_ext(text, options) {
        page.event(event);
        if page.out.len() > max {
            while !page.open.is_empty() {
                page.close();
            }
            page.out.push_str(CUT);
            break;
        }
    }
    page.out
}

/// What ends an element that was started.
enum End {
    /// Its tag was left out.
    Nothing,
    Tag(&'static str),
    /// A link: another one inside it would not be HTML.
    Anchor,
    /// A picture, with where its description starts.
    Picture {
        linked: bool,
        from: usize,
    },
    Raw,
}

struct Page {
    out: String,
    open: Vec<End>,
    columns: Vec<Alignment>,
    column: usize,
    in_head: bool,
    anchors: usize,
    /// The HTML block being read: what it is shows only at its end.
    raw: Option<String>,
}

impl Page {
    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::Start(tag) => self.start(tag),
            Event::End(_) => self.close(),
            Event::Text(text) => self.text(&text),
            Event::Code(code) => {
                self.out.push_str("<code>");
                self.text(&code);
                self.out.push_str("</code>");
            }
            Event::Html(html) => match &mut self.raw {
                Some(raw) => raw.push_str(&html),
                None => self.text(&html),
            },
            Event::InlineHtml(html) => match &*html {
                "<br>" | "<br/>" | "<br />" => self.out.push_str("<br>"),
                html if is_comment(html) => {}
                html => self.text(html),
            },
            Event::SoftBreak => self.out.push('\n'),
            Event::HardBreak => self.out.push_str("<br>"),
            Event::Rule => self.out.push_str("<hr>"),
            Event::TaskListMarker(done) => self.out.push_str(if done { "☑ " } else { "☐ " }),
            Event::InlineMath(text) | Event::DisplayMath(text) | Event::FootnoteReference(text) => {
                self.text(&text)
            }
        }
    }

    fn start(&mut self, tag: Tag<'_>) {
        if self.open.len() >= MAX_DEPTH {
            // A block that lost its tag must not run into the text before it.
            self.out.push(' ');
            self.open.push(End::Nothing);
            return;
        }
        let end = match tag {
            Tag::Paragraph => self.tag("<p>", "</p>"),
            // Under the page's own headings.
            Tag::Heading { level, .. } => match level {
                HeadingLevel::H1 => self.tag("<h4>", "</h4>"),
                HeadingLevel::H2 => self.tag("<h5>", "</h5>"),
                _ => self.tag("<h6>", "</h6>"),
            },
            Tag::BlockQuote(_) => self.tag("<blockquote>", "</blockquote>"),
            Tag::CodeBlock(_) => self.tag("<pre><code>", "</code></pre>"),
            Tag::List(None) => self.tag("<ul>", "</ul>"),
            Tag::List(Some(first)) => {
                let _ = write!(self.out, "<ol start=\"{first}\">");
                End::Tag("</ol>")
            }
            Tag::Item => self.tag("<li>", "</li>"),
            Tag::Table(columns) => {
                self.columns = columns;
                self.tag("<table>", "</table>")
            }
            Tag::TableHead => {
                self.in_head = true;
                self.column = 0;
                self.tag("<thead><tr>", "</tr></thead>")
            }
            Tag::TableRow => {
                self.in_head = false;
                self.column = 0;
                self.tag("<tr>", "</tr>")
            }
            Tag::TableCell => {
                let align = match self.columns.get(self.column) {
                    Some(Alignment::Right) => " data-align=\"right\"",
                    Some(Alignment::Center) => " data-align=\"center\"",
                    _ => "",
                };
                self.column += 1;
                let (name, end) = if self.in_head {
                    ("th", "</th>")
                } else {
                    ("td", "</td>")
                };
                let _ = write!(self.out, "<{name}{align}>");
                End::Tag(end)
            }
            Tag::Emphasis => self.tag("<em>", "</em>"),
            Tag::Strong => self.tag("<strong>", "</strong>"),
            Tag::Strikethrough => self.tag("<del>", "</del>"),
            Tag::Link { dest_url, .. } => {
                if self.anchor(&dest_url) {
                    End::Anchor
                } else {
                    End::Nothing
                }
            }
            Tag::Image { dest_url, .. } => End::Picture {
                linked: self.anchor(&dest_url),
                from: self.out.len(),
            },
            Tag::HtmlBlock => {
                self.raw = Some(String::new());
                End::Raw
            }
            _ => End::Nothing,
        };
        self.open.push(end);
    }

    fn tag(&mut self, start: &str, end: &'static str) -> End {
        self.out.push_str(start);
        End::Tag(end)
    }

    /// Starts a link when `target` may be one. The address is written as the parser of addresses understood it.
    fn anchor(&mut self, target: &str) -> bool {
        if self.anchors > 0 {
            return false;
        }
        let Some(url) = Url::parse(target).ok().filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none()
        }) else {
            return false;
        };
        self.out.push_str("<a href=\"");
        self.text(url.as_str());
        self.out
            .push_str("\" target=\"_blank\" rel=\"nofollow noopener noreferrer\">");
        self.anchors += 1;
        true
    }

    fn close(&mut self) {
        match self.open.pop() {
            None | Some(End::Nothing) => {}
            Some(End::Tag(end)) => self.out.push_str(end),
            Some(End::Anchor) => {
                self.anchors -= 1;
                self.out.push_str("</a>");
            }
            Some(End::Picture { linked, from }) => {
                if self.out.len() == from {
                    self.out.push_str("picture");
                }
                if linked {
                    self.anchors -= 1;
                    self.out.push_str("</a>");
                }
            }
            Some(End::Raw) => {
                if let Some(raw) = self.raw.take()
                    && !is_comment(&raw)
                {
                    self.out.push_str("<p>");
                    self.text(raw.trim());
                    self.out.push_str("</p>");
                }
            }
        }
    }

    fn text(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '>' => self.out.push_str("&gt;"),
                '"' => self.out.push_str("&quot;"),
                '\'' => self.out.push_str("&#39;"),
                '\n' | '\t' => self.out.push(c),
                // Marks that change the direction make a line read as something it is not.
                '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
                c if c.is_control() => {}
                c => self.out.push(c),
            }
        }
    }
}

/// A comment and nothing after it.
fn is_comment(html: &str) -> bool {
    html.trim()
        .strip_circumfix("<!--", "-->")
        .is_some_and(|inside| !inside.contains("-->"))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn page(text: &str) -> String {
        html(text, 1 << 20)
    }

    #[test]
    fn a_report_with_a_table_code_and_links_is_a_page() {
        let text = "# Coverage\n\n| File | Lines |\n|---|--:|\n| `a.rs` | 91 % |\n\n- [x] done\n\n```sh\nmake <all>\n```\nsee [the log](https://ci.example/log?a=1&b=2)";
        assert_eq!(
            page(text),
            "<h4>Coverage</h4><table><thead><tr><th>File</th><th data-align=\"right\">Lines</th></tr></thead>\
             <tr><td><code>a.rs</code></td><td data-align=\"right\">91 %</td></tr></table>\
             <ul><li>☑ done</li></ul><pre><code>make &lt;all&gt;\n</code></pre>\
             <p>see <a href=\"https://ci.example/log?a=1&amp;b=2\" target=\"_blank\" \
             rel=\"nofollow noopener noreferrer\">the log</a></p>"
        );
    }

    #[test]
    fn nothing_the_job_writes_becomes_markup_or_a_request() {
        assert_eq!(
            page("<script>alert(1)</script>"),
            "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"
        );
        assert_eq!(
            page("a <img src=x onerror=alert(1)> b"),
            "<p>a &lt;img src=x onerror=alert(1)&gt; b</p>"
        );
        assert_eq!(
            page("<!-- for a bot\n\nstill -->\n\nx<br>y<!-- z -->"),
            "<p>x<br>y</p>"
        );
        for target in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java&#10;script:alert(1)",
            "data:text/html,x",
            "//evil.example",
            "/logout",
            "https://ci.example@evil.example/",
            "file:///etc/passwd",
        ] {
            assert_eq!(page(&format!("[go](<{target}>)")), "<p>go</p>", "{target}");
        }
        let hostile = page("[a](https://x.example/\"onclick=\"b) ![](https://x.example/p.png)");
        assert!(!hostile.contains("\"onclick"), "{hostile}");
        assert!(!hostile.contains("<img"), "{hostile}");
        assert!(hostile.ends_with(">picture</a></p>"), "{hostile}");
        // A badge: one link, never one inside another.
        let badge = page("[![build](https://x.example/b.svg)](https://x.example/)");
        assert_eq!(badge.matches("<a ").count(), 1);
        assert_eq!(page("a\u{202e}b\u{0}c\u{1b}[31m"), "<p>abc[31m</p>");
    }

    #[test]
    fn deep_nesting_and_a_cut_page_leave_every_element_closed() {
        let balanced = |html: &str| {
            for name in [
                "blockquote",
                "p",
                "table",
                "thead",
                "tr",
                "td",
                "em",
                "li",
                "a",
            ] {
                let opened = html.matches(&format!("<{name}>")).count()
                    + html.matches(&format!("<{name} ")).count();
                assert_eq!(
                    opened,
                    html.matches(&format!("</{name}>")).count(),
                    "{name}"
                );
            }
        };
        let deep = page(&format!("{}x", "> ".repeat(500)));
        assert!(deep.matches("<blockquote>").count() <= MAX_DEPTH);
        assert!(deep.contains('x'));
        balanced(&deep);
        for max in [1, 40, 90, 400] {
            let cut = html(
                &"| a | *b* |\n|---|---|\n| [c](https://x.example) | d |\n".repeat(20),
                max,
            );
            assert!(cut.ends_with(CUT));
            balanced(&cut);
        }
    }

    #[test]
    fn text_made_to_be_slow_or_to_grow_stays_bounded() {
        let size = sentinel_protocol::limits::MAX_STEP_SUMMARY_BYTES;
        let fill = |unit: &str| unit.repeat(size / unit.len());
        let half = size / 2;
        let wide = format!(
            "{}\n{}\n{}",
            "|a".repeat(half / 4),
            "|-".repeat(half / 4),
            "|\n".repeat(half / 2)
        );
        let references = format!(
            "[a]: https://x.example/{}\n\n{}",
            "u".repeat(half),
            "[a] ".repeat(half / 4)
        );
        for text in [
            fill("["),
            fill("![["),
            fill("[a]("),
            fill("*a _b "),
            fill("`a`` "),
            fill("> "),
            fill("- "),
            fill("<!--"),
            fill("<a "),
            fill("&"),
            fill("\\"),
            wide,
            references,
        ] {
            let began = Instant::now();
            let out = html(&text, 1 << 20);
            let took = began.elapsed();
            assert!(
                out.len() < 2 << 20,
                "{} bytes from {:?}",
                out.len(),
                &text[..8]
            );
            assert!(
                took < Duration::from_secs(10),
                "{took:?} for {:?}",
                &text[..8]
            );
            println!("{:?}: {took:?}, {} bytes", &text[..8], out.len());
        }
    }
}
