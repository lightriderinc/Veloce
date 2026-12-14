//! Where a match sits in the code, from a real parse of the file (tree-sitter),
//! for the languages below. A match in a comment, a docstring, the text of a
//! message, a test title or a test's name is a mention, not a use. Anything
//! else stays a use. A string whose purpose the syntax does not show (not an
//! argument of an output, error or test call, not a title field) gets no
//! answer here, and the line rules decide as before: this module only turns
//! a use into a mention when the syntax itself says so.

use tree_sitter::{Language, Node, Parser, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Code,
    Comment,
    Message,
    TestName,
}

impl Role {
    /// The label shown with a mention.
    pub fn why(self) -> &'static str {
        match self {
            Role::Code => "",
            Role::Comment => "comment or documentation",
            Role::Message => "text in a message",
            Role::TestName => "name of a test",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    Java,
    CSharp,
    C,
    Cpp,
    Rust,
    Php,
    Ruby,
}

fn lang_of(ext: &str) -> Option<Lang> {
    Some(match ext {
        "py" | "pyi" => Lang::Python,
        "js" | "jsx" | "mjs" | "cjs" => Lang::JavaScript,
        "ts" | "mts" | "cts" => Lang::TypeScript,
        "tsx" => Lang::Tsx,
        "go" => Lang::Go,
        "java" => Lang::Java,
        "cs" => Lang::CSharp,
        "c" => Lang::C,
        "h" | "hh" | "hpp" | "hxx" | "cc" | "cpp" | "cxx" => Lang::Cpp,
        "rs" => Lang::Rust,
        "php" => Lang::Php,
        "rb" => Lang::Ruby,
        _ => return None,
    })
}

fn grammar(lang: Lang) -> Language {
    match lang {
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
    }
}

pub struct Syntax<'a> {
    tree: Tree,
    src: &'a str,
    lang: Lang,
    /// A Go test file (name ending in _test.go), where table rows start with a title.
    go_test: bool,
}

/// Parses the file, or None for a language not listed above.
pub fn parse<'a>(ext: &str, name: &str, src: &'a str) -> Option<Syntax<'a>> {
    let lang = lang_of(ext)?;
    let mut parser = Parser::new();
    parser.set_language(&grammar(lang)).ok()?;
    let tree = parser.parse(src, None)?;
    Some(Syntax { tree, src, lang, go_test: lang == Lang::Go && name.ends_with("_test.go") })
}

const STRING_KINDS: &[&str] = &[
    "string",
    "string_literal",
    "interpreted_string_literal",
    "raw_string_literal",
    "template_string",
    "encapsed_string",
    "verbatim_string_literal",
    "interpolated_string_expression",
    "interpolated_verbatim_string_expression",
    "concatenated_string",
    "heredoc",
    "nowdoc",
    "character_literal",
    "char_literal",
    "text_block",
];

/// Nodes a string passes through on its way to the call or field that uses it.
const PASS_THROUGH: &[&str] = &[
    "argument",
    "arguments",
    "argument_list",
    "token_tree",
    "binary_expression",
    "binary_operator",
    "binary",
    "parenthesized_expression",
    "concatenated_string",
    "template_substitution",
    "interpolation",
    "expression_list",
    "literal_element",
    "keyword_argument",
    "named_argument",
    "spread_element",
    "await_expression",
];

const CALL_KINDS: &[&str] = &[
    "call",
    "call_expression",
    "method_invocation",
    "invocation_expression",
    "function_call_expression",
    "member_call_expression",
    "scoped_call_expression",
    "nullsafe_member_call_expression",
    "object_creation_expression",
    "new_expression",
    "macro_invocation",
    "explicit_constructor_invocation",
];

/// Calls whose string arguments are always text for a person: output, logging
/// and errors. Lower case; compared with the last part of the called name.
const OUTPUT_CALLS: &[&str] = &[
    "print", "println", "printf", "eprint", "eprintln", "fprintf", "puts", "echo", "write", "writeln", "writeline",
    "log", "logf", "logln", "info", "infof", "debug", "debugf", "warn", "warnf", "warning", "error", "errorf",
    "fatal", "fatalf", "panic", "panicf", "trace", "tracef", "notice", "critical", "exception", "fail", "failf",
    "raise", "abort", "die", "alert", "skip", "skipf", "skiptest",
];

/// Calls whose first string argument is a test's title.
const TEST_TITLE_CALLS: &[&str] = &["it", "describe", "context", "test", "specify", "scenario", "feature", "fit", "xit", "xdescribe"];

/// Struct, object and dictionary fields that hold a title or a message.
const TITLE_FIELDS: &[&str] = &[
    "name", "title", "desc", "description", "msg", "message", "label", "summary", "reason", "comment", "help", "text",
    "testname", "test_name", "case", "scenario",
];

fn last_name(text: &str) -> String {
    let t = text.trim().trim_end_matches('!');
    let t = t.rsplit(|c: char| c == '.' || c == ':' || c == '>' || c == '\\' || c == ' ').next().unwrap_or(t);
    t.trim_start_matches('$').trim_start_matches('@').to_ascii_lowercase()
}

/// Words of an identifier: TestEd25519Verify -> test, ed25519, verify.
fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' || c == '-' || c == '.' {
            if !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        let split = i > 0 && c.is_ascii_uppercase() && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        if split && !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

fn test_word(name: &str) -> bool {
    words(name).iter().any(|w| matches!(w.as_str(), "test" | "tests" | "testdata" | "fixture" | "fixtures" | "mock" | "mocks"))
}

impl<'a> Syntax<'a> {
    fn text(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    /// The name of what a call calls, lower case: "writeline" for
    /// Console.WriteLine(...), "argumentexception" for new ArgumentException(...).
    fn callee(&self, call: Node) -> String {
        for field in ["function", "name", "method", "macro", "constructor", "type"] {
            if let Some(f) = call.child_by_field_name(field) {
                return last_name(self.text(f));
            }
        }
        // PHP `new \Exception(...)`, Java/C# without a field name: the first named child.
        let mut c = call.walk();
        let first = call.named_children(&mut c).next();
        first.map(|f| last_name(self.text(f))).unwrap_or_default()
    }

    /// Role of the bytes [start, end) of the file, or None when the parse
    /// cannot say: a syntax error around them, or a string whose purpose the
    /// syntax does not show.
    pub fn role(&self, start: usize, end: usize) -> Option<Role> {
        let root = self.tree.root_node();
        let node = root.descendant_for_byte_range(start, end)?;
        let mut ancestors = Vec::new();
        let mut cur = Some(node);
        while let Some(n) = cur {
            if n.is_error() || n.is_missing() {
                return None;
            }
            ancestors.push(n);
            cur = n.parent();
        }
        if ancestors.iter().any(|n| n.kind().contains("comment")) {
            return Some(Role::Comment);
        }
        // The outermost string around the match.
        if let Some(pos) = ancestors.iter().rposition(|n| STRING_KINDS.contains(&n.kind())) {
            return self.string_role(ancestors[pos]);
        }
        // An identifier that only contains the algorithm in a longer name:
        // ed25519TestData, TestEd25519Verify.
        let k = node.kind();
        let ident = k.ends_with("identifier") || k == "constant" || k == "name" || k == "property_identifier";
        if ident && (node.end_byte() - node.start_byte()) > (end - start) && test_word(self.text(node)) {
            return Some(Role::TestName);
        }
        Some(Role::Code)
    }

    fn string_role(&self, s: Node) -> Option<Role> {
        let content = self.text(s);
        let mut child = s;
        let mut up = s.parent();
        while let Some(p) = up {
            let kind = p.kind();
            // A Python string standing alone as a statement is documentation.
            if self.lang == Lang::Python && kind == "expression_statement" && p.named_child_count() == 1 {
                return Some(Role::Comment);
            }
            if matches!(kind, "throw_statement" | "throw_expression" | "raise_statement" | "echo_statement" | "print_statement") {
                return Some(Role::Message);
            }
            if kind.contains("annotation") || kind == "attribute" {
                let name = p.child_by_field_name("name").map(|n| last_name(self.text(n))).unwrap_or_default();
                if name == "displayname" || name == "description" {
                    return Some(Role::TestName);
                }
            }
            // Go table tests: {"Basic ES256", ...}, a row whose first entry is
            // a title with a space in it.
            if self.go_test && kind == "literal_element" {
                if let Some(row) = p.parent().filter(|r| r.kind() == "literal_value") {
                    let first = row.named_child(0).map_or(false, |f| f.id() == p.id());
                    let title = content.trim_matches(|c| c == '"' || c == '`').contains(' ');
                    if first && title && row.named_child_count() >= 2 {
                        return Some(Role::TestName);
                    }
                }
            }
            if CALL_KINDS.contains(&kind) {
                // The string must be an argument, not part of what is called.
                let in_args = p
                    .child_by_field_name("arguments")
                    .map_or(true, |a| a.start_byte() <= child.start_byte() && child.end_byte() <= a.end_byte());
                if !in_args {
                    break;
                }
                let name = self.callee(p);
                let raw = self.text(p);
                if OUTPUT_CALLS.contains(&name.as_str())
                    || name.contains("error")
                    || name.contains("exception")
                    || (name.ends_with("err") && name.len() > 3)
                {
                    return Some(Role::Message);
                }
                if TEST_TITLE_CALLS.contains(&name.as_str()) && self.first_argument_is(p, s) {
                    return Some(Role::TestName);
                }
                // Go subtests: t.Run("title", func...).
                if self.lang == Lang::Go && name == "run" && raw.contains(".Run(") && self.first_argument_is(p, s) {
                    return Some(Role::TestName);
                }
                break;
            }
            if matches!(kind, "pair" | "keyed_element" | "assignment" | "assignment_expression" | "keyword_argument" | "variable_declarator" | "field_initializer" | "initializer_pair" | "element_binding_expression") {
                let key = p
                    .child_by_field_name("key")
                    .or_else(|| p.child_by_field_name("left"))
                    .or_else(|| p.child_by_field_name("name"))
                    .or_else(|| p.named_child(0));
                if let Some(key) = key {
                    if key.id() != child.id() {
                        let name = last_name(self.text(key).trim_matches(|c| c == '"' || c == '\'' || c == ':'));
                        if TITLE_FIELDS.contains(&name.as_str()) && content.trim_matches(|c| c == '"' || c == '\'' || c == '`').contains(' ') {
                            return Some(Role::TestName);
                        }
                    }
                }
                break;
            }
            if !PASS_THROUGH.contains(&kind) && !STRING_KINDS.contains(&kind) {
                break;
            }
            child = p;
            up = p.parent();
        }
        // The syntax does not show what the string is for.
        None
    }

    fn first_argument_is(&self, call: Node, s: Node) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        let mut c = args.walk();
        let first = args.named_children(&mut c).next();
        first.map_or(false, |a| a.start_byte() <= s.start_byte() && s.end_byte() <= a.end_byte())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counted: a use, or a string left to the line rules.
    fn counted(r: Option<Role>) -> bool {
        matches!(r, None | Some(Role::Code))
    }

    fn role(ext: &str, src: &str, needle: &str) -> Option<Role> {
        role_in(ext, "x", src, needle)
    }

    fn role_in(ext: &str, name: &str, src: &str, needle: &str) -> Option<Role> {
        let s = parse(ext, name, src).unwrap();
        let at = src.find(needle).unwrap();
        s.role(at, at + needle.len())
    }

    #[test]
    fn uses_stay_uses() {
        assert!(counted(role("py", "k = rsa.generate_private_key(65537, 2048)\n", "rsa.generate_private_key")));
        assert!(counted(role("java", "class A { void f() { KeyPairGenerator.getInstance(\"RSA\"); } }", "RSA")));
        assert!(counted(role("js", "jwt.sign(p, k, { algorithm: 'RS256' });", "RS256")));
        assert!(counted(role("js", "crypto.subtle.generateKey({ name: \"RSA-OAEP\", modulusLength: 2048 });", "RSA-OAEP")));
        assert!(counted(role("php", "<?php $this->assertSame('RS256', $alg);", "RS256")));
        assert!(counted(role("c", "int f(void){ EVP_PKEY_Q_keygen(NULL,NULL,\"RSA\",2048); }", "RSA")));
        assert!(counted(role("go", "package x\nfunc f() { k, _ := rsa.GenerateKey(r, 2048) }\n", "rsa.GenerateKey")));
        assert!(counted(role("rb", "k = OpenSSL::PKey::RSA.new(2048)\n", "RSA")));
        assert!(counted(role("cs", "class A { void F() { var r = RSA.Create(2048); } }", "RSA")));
        // A key variable is a use; only test-related names are not.
        assert!(counted(role("go", "package x\nfunc f() { sign(rsaPrivateKey) }\n", "rsa")));
    }

    #[test]
    fn comments_and_docstrings() {
        assert_eq!(role("c", "int f(void){ g(); /* RSA */ }", "RSA"), Some(Role::Comment));
        assert_eq!(role("py", "def f():\n    \"\"\"Uses RSA.\"\"\"\n    pass\n", "RSA"), Some(Role::Comment));
        assert_eq!(role("rs", "/// RSA keys\nfn f() {}\n", "RSA"), Some(Role::Comment));
        // A '#' inside a string is not a comment.
        assert!(counted(role("py", "x = f(\"#\", \"RS256\")\n", "RS256")));
    }

    #[test]
    fn messages() {
        assert_eq!(role("py", "log.info(\"RSA key made\")\n", "RSA"), Some(Role::Message));
        assert_eq!(role("py", "raise ValueError(\"RSA too small\")\n", "RSA"), Some(Role::Message));
        assert_eq!(role("go", "package x\nfunc f() error { return fmt.Errorf(\"bad RSA key: %w\", err) }\n", "RSA"), Some(Role::Message));
        assert_eq!(role("js", "console.log(`RS256 ${x}`);", "RS256"), Some(Role::Message));
        assert_eq!(role("js", "throw new Error('RS256 requires a key');", "RS256"), Some(Role::Message));
        assert_eq!(role("cs", "class A { void F() { Console.WriteLine($\"Using RSA-2048 {x}\"); } }", "RSA-2048"), Some(Role::Message));
        assert_eq!(role("java", "class A { void f() { throw new IllegalStateException(\"RSA\"); } }", "RSA"), Some(Role::Message));
        assert_eq!(role("rb", "puts \"RSA done\"\n", "RSA"), Some(Role::Message));
        assert_eq!(role("php", "<?php echo \"RSA done\";", "RSA"), Some(Role::Message));
        assert_eq!(role("rs", "fn f(){ panic!(\"RSA bad\"); }", "RSA"), Some(Role::Message));
        assert_eq!(role("c", "int f(void){ printf(\"RSA: %d\\n\", x); }", "RSA"), Some(Role::Message));
    }

    #[test]
    fn test_titles_and_names() {
        assert_eq!(role("go", "package x\nvar t = []struct{ name string }{{name: \"Basic ES256\"}}\n", "ES256"), Some(Role::TestName));
        assert_eq!(role("go", "package x\nfunc f(t *testing.T) { t.Run(\"ES256\", func(t *testing.T) {}) }\n", "ES256"), Some(Role::TestName));
        assert_eq!(role("js", "it('signs with RS256', () => {});", "RS256"), Some(Role::TestName));
        assert_eq!(role("rb", "it 'signs with RS256' do end\n", "RS256"), Some(Role::TestName));
        assert_eq!(role("py", "x = {\"name\": \"Basic ES256\"}\n", "ES256"), Some(Role::TestName));
        assert_eq!(role("go", "package x\nfunc f() { x := ed25519TestData }\n", "ed25519"), Some(Role::TestName));
        assert_eq!(role("go", "package x\nfunc TestEd25519Verify(t *testing.T) {}\n", "Ed25519"), Some(Role::TestName));
        // Go table tests: a positional title, only in test files and only with a space.
        let table = "package x\nvar tests = []struct{ name, alg string }{\n\t{\"Basic ES256\", \"ES256\"},\n}\n";
        assert_eq!(role_in("go", "x_test.go", table, "Basic ES256"), Some(Role::TestName));
        assert!(counted(role_in("go", "x_test.go", table, "\"ES256\"")));
        assert!(counted(role_in("go", "x.go", table, "Basic ES256")));
        // A one-word name value is a setting, not a title.
        assert!(counted(role("py", "x = {\"name\": \"ES256\"}\n", "ES256")));
        // A list of algorithms built across preprocessor lines is not a message.
        assert!(counted(role("c", "const char *f(void) {\n    return \"rsa-sha2-512,rsa-sha2-256\"\n#if X\n        \",ssh-rsa\"\n#endif\n        ;\n}\n", "ssh-rsa")));
        // Key data in a string is not a message.
        assert!(counted(role("php", "<?php $key = '   {\"kty\":\"OKP\",\"crv\":\"Ed25519\", \"x\": \"is a test key\"}';", "Ed25519")));
    }

    #[test]
    fn syntax_errors_fall_back() {
        assert_eq!(role("py", "def f(:\n    rsa.generate_private_key(\n", "rsa.generate_private_key"), None);
    }
}
