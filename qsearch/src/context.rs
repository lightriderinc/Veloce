// Where a pattern match sits: in code, or only in a comment or in
// documentation. A name in a comment ("TODO: replace RSA") or a README is a
// mention, not a use of the algorithm, and is reported as such.
//
// The rules are per language family and deliberately simple: line comments,
// block comments that span lines, and string literals on one line (so that
// "https://" in a string does not start a comment). They err towards
// "code": anything not clearly a comment counts as use.

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Family {
    Slash,     // C, C++, Rust, Go, Java, C#, JS/TS, Swift, Kotlin, Scala, ObjC
    SlashHash, // PHP, Terraform: // /* */ and #
    Python,    // # and triple-quoted strings (docstrings)
    Hash,      // shell, Ruby, YAML, TOML, CMake, .properties, .env
    HashSemi,  // INI-like: # and ; comments
    Xml,       // <!-- -->
    Doc,       // Markdown, plain text: every line is documentation
    Plain,     // JSON, PEM and other files without comments
}

pub fn family(ext: &str) -> Family {
    match ext {
        "c" | "h" | "cpp" | "hpp" | "cc" | "hh" | "rs" | "go" | "js" | "ts" | "java" | "cs"
        | "swift" | "kt" | "scala" | "m" | "mm" | "gradle" => Family::Slash,
        "php" | "tf" => Family::SlashHash,
        "py" => Family::Python,
        "rb" | "sh" | "yaml" | "yml" | "toml" | "cmake" | "properties" | "env" => Family::Hash,
        "cfg" | "conf" | "ini" => Family::HashSemi,
        "xml" => Family::Xml,
        "md" | "txt" => Family::Doc,
        _ => Family::Plain,
    }
}

pub struct CommentScanner {
    family: Family,
    block_end: Option<&'static [u8]>,
}

impl CommentScanner {
    pub fn new(family: Family) -> Self {
        CommentScanner { family, block_end: None }
    }

    pub fn is_documentation(&self) -> bool {
        self.family == Family::Doc
    }

    // One flag per byte of the line: true where the byte is inside a
    // comment (or documentation). Must be called for every line in order,
    // because block comments carry over to the next line.
    #[cfg(test)]
    pub fn line_mask(&mut self, line: &str) -> Vec<bool> {
        self.scan(line, true)
    }

    // Same as line_mask, but builds the flags only when `want` is true (a
    // pattern matched on this line). Otherwise it only carries the block
    // comment state to the next line and returns an empty vector, which
    // callers read as "no comment". Most lines take one of the fast paths.
    pub fn scan(&mut self, line: &str, want: bool) -> Vec<bool> {
        let b = line.as_bytes();
        match self.family {
            Family::Plain => return Vec::new(),
            Family::Doc => return if want { vec![true; b.len()] } else { Vec::new() },
            _ => {}
        }
        // No match on this line: only a block comment opening here matters
        // for the next lines. Most lines have none (one fast substring test).
        if !want && self.block_end.is_none() {
            let opens_block = match self.family {
                Family::Slash | Family::SlashHash => line.contains("/*"),
                Family::Python => line.contains("\"\"\"") || line.contains("'''"),
                Family::Xml => line.contains("<!--"),
                _ => false,
            };
            if !opens_block {
                return Vec::new();
            }
        }
        let all = |value: bool| if want { vec![value; b.len()] } else { Vec::new() };
        let mut i = 0;
        // Inside a block comment: find its end with a substring search.
        if let Some(end) = self.block_end {
            let end_str = std::str::from_utf8(end).unwrap_or("*/");
            match line.find(end_str) {
                None => return all(true),
                Some(k) => {
                    i = k + end.len();
                    self.block_end = None;
                }
            }
        }
        // Nothing on the rest of the line can open a comment or a string.
        let open_chars = |c: char| matches!(c, '/' | '#' | '"' | '\'' | '<' | ';');
        if !line[i..].contains(open_chars) {
            let mut mask = all(false);
            if want {
                mask[..i].iter_mut().for_each(|m| *m = true);
            }
            return mask;
        }
        let mut mask = all(false);
        if want {
            mask[..i].iter_mut().for_each(|m| *m = true);
        }
        let slash = matches!(self.family, Family::Slash | Family::SlashHash);
        let hash = matches!(
            self.family,
            Family::SlashHash | Family::Python | Family::Hash | Family::HashSemi
        );
        let single_quotes = matches!(self.family, Family::Python | Family::Hash | Family::HashSemi | Family::SlashHash);
        if i == 0 && self.family == Family::HashSemi && line.trim_start().starts_with(';') {
            return all(true);
        }
        let mut in_str: Option<u8> = None;
        while i < b.len() {
            if let Some(end) = self.block_end {
                if b[i..].starts_with(end) {
                    if want {
                        mask[i..i + end.len()].iter_mut().for_each(|m| *m = true);
                    }
                    i += end.len();
                    self.block_end = None;
                } else {
                    if want {
                        mask[i] = true;
                    }
                    i += 1;
                }
                continue;
            }
            if let Some(q) = in_str {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    in_str = None;
                }
                i += 1;
                continue;
            }
            let rest = &b[i..];
            if self.family == Family::Python && (rest.starts_with(b"\"\"\"") || rest.starts_with(b"'''")) {
                self.block_end = Some(if rest[0] == b'"' { b"\"\"\"" } else { b"'''" });
                if want {
                    mask[i..i + 3].iter_mut().for_each(|m| *m = true);
                }
                i += 3;
                continue;
            }
            if self.family == Family::Xml && rest.starts_with(b"<!--") {
                self.block_end = Some(b"-->");
                if want {
                    mask[i..i + 4].iter_mut().for_each(|m| *m = true);
                }
                i += 4;
                continue;
            }
            if slash && rest.starts_with(b"/*") {
                self.block_end = Some(b"*/");
                if want {
                    mask[i..i + 2].iter_mut().for_each(|m| *m = true);
                }
                i += 2;
                continue;
            }
            if slash && rest.starts_with(b"//") {
                if want {
                    mask[i..].iter_mut().for_each(|m| *m = true);
                }
                break;
            }
            // '#' starts a comment at the start of the line or after a space
            // (YAML and shell: "a#b" and "${#x}" are not comments).
            if hash && b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
                if want {
                    mask[i..].iter_mut().for_each(|m| *m = true);
                }
                break;
            }
            if b[i] == b'"' || (single_quotes && b[i] == b'\'') {
                in_str = Some(b[i]);
            }
            i += 1;
        }
        mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked(family: Family, lines: &[&str], needle: &str) -> Vec<bool> {
        let mut s = CommentScanner::new(family);
        lines
            .iter()
            .map(|l| {
                let m = s.line_mask(l);
                l.find(needle).and_then(|p| m.get(p).copied()).unwrap_or(false)
            })
            .collect()
    }

    #[test]
    fn slash_comments() {
        let lines = [
            "RSA_generate_key(2048); // RSA_generate_key is legacy",
            "// TODO: replace RSA_generate_key",
            "x = \"https://example.com\"; RSA_generate_key();",
            "/* RSA_generate_key",
            "   RSA_generate_key */ RSA_generate_key();",
            "RSA_generate_key();",
        ];
        assert_eq!(masked(Family::Slash, &lines, "RSA_generate_key"), [false, true, false, true, true, false]);
        let mut s = CommentScanner::new(Family::Slash);
        let line = "f(); /* MD5 */ MD5_Init();";
        let m = s.line_mask(line);
        assert!(m[line.find("MD5").unwrap()]);
        assert!(!m[line.rfind("MD5").unwrap()]);
    }

    #[test]
    fn hash_and_python() {
        assert_eq!(
            masked(Family::Hash, &["curve: secp256r1  # secp256r1 default", "# secp256r1", "url: a#secp256r1"], "secp256r1"),
            [false, true, false]
        );
        let py = ["def f():", "    \"\"\"Uses RSA-2048 keys.", "    RSA-2048 again\"\"\"", "    k = 'RSA-2048'  # RSA-2048"];
        assert_eq!(masked(Family::Python, &py, "RSA-2048"), [false, true, true, false]);
        assert_eq!(masked(Family::HashSemi, &["; MD5 here", "hash=MD5 ; note"], "MD5"), [true, false]);
    }

    #[test]
    fn state_carries_over_lines_without_flags() {
        // Lines without a match are scanned with want = false: no flags,
        // but the open block comment must still be tracked.
        let mut s = CommentScanner::new(Family::Slash);
        assert!(s.scan("int x; /* start of a block", false).is_empty());
        assert!(s.scan("   still inside", false).is_empty());
        let line = "   end */ RSA_generate_key();";
        let m = s.scan(line, true);
        assert!(m[line.find("end").unwrap()] && !m[line.find("RSA").unwrap()]);
        let line = "/* a */ /* b */ MD5(); /* c";
        let m = s.scan(line, true);
        assert!(!m[line.find("MD5").unwrap()]);
        assert!(s.scan("MD5 */ x", true)[0]);
    }

    #[test]
    fn xml_doc_plain() {
        assert_eq!(masked(Family::Xml, &["<!-- RC4", "RC4 --> <c>RC4</c>"], "RC4"), [true, true]);
        assert_eq!(masked(Family::Doc, &["Use ML-KEM"], "ML-KEM"), [true]);
        assert_eq!(masked(Family::Plain, &["\"alg\": \"RSA\" // x"], "RSA"), [false]);
    }
}
