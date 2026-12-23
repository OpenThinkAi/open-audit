//! Character classes and terminal sanitisers shared by `evidence`, `run`,
//! `output`, `resolve` and `cli`.

/// Invisible formatting characters that `char::is_control` misses: bidi
/// embeddings, overrides, isolates and marks (U+061C, U+200E/F,
/// U+202A–U+202E, U+2066–U+2069), zero-width and invisible characters
/// (U+180E, U+200B–U+200D, U+2060–U+2064, U+FEFF), and the Unicode
/// line/paragraph separators (U+2028/U+2029). Subject-derived text can use
/// them to reorder or hide what a terminal displays ("Trojan Source"
/// style), so they are treated like control characters.
pub(crate) fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strip control characters (keeping `\n` and `\t`) and invisible
/// bidi/zero-width characters from text that came from the model, the
/// subject or a repo-local spec, before it's printed to a terminal.
/// Otherwise an audited file can smuggle escape sequences through a finding
/// (OSC 52 clipboard writes, cursor moves that paint over a CRITICAL, fake
/// hyperlinks) or reorder a displayed path with a bidi override. JSON
/// output doesn't need this; serde escapes control characters and consumers
/// render it themselves.
pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .filter(|&c| (!c.is_control() || c == '\n' || c == '\t') && !is_invisible_format(c))
        .collect()
}

/// `clean` for names and paths printed on one line: a newline or tab in a
/// file name becomes a space, so it can't forge an extra line of output.
pub(crate) fn clean_line(s: &str) -> String {
    clean(s).replace(['\n', '\t'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_escape_sequences_but_keeps_layout() {
        let hostile = "ok\u{1b}]52;c;cm0gLXJmIH4=\u{7}\u{1b}[2Aline\n\tnext\r\u{9b}31m";
        assert_eq!(clean(hostile), "ok]52;c;cm0gLXJmIH4=[2Aline\n\tnext31m");
    }

    #[test]
    fn clean_strips_bidi_and_zero_width() {
        let hostile = "src/\u{202E}sr.exe\u{202C}\u{200B}\u{2066}x\u{2069}\u{FEFF}.rs";
        assert_eq!(clean(hostile), "src/sr.exex.rs");
        assert_eq!(clean("café ü"), "café ü");
    }

    #[test]
    fn clean_line_keeps_names_on_one_line() {
        assert_eq!(clean_line("a\n  b\tc\u{1b}[2A\u{202E}"), "a   b c[2A");
    }

    #[test]
    fn flags_bidi_and_zero_width_only() {
        for c in [
            '\u{061C}', '\u{180E}', '\u{200B}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2028}',
            '\u{2029}', '\u{202A}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2069}', '\u{FEFF}',
        ] {
            assert!(is_invisible_format(c), "{:?} should be flagged", c);
        }
        for c in ['a', 'é', 'ü', '\u{2027}', '\u{2065}', '\u{2070}', ' ', '-'] {
            assert!(!is_invisible_format(c), "{:?} should not be flagged", c);
        }
    }
}
