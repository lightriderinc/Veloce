// Minimal JSON writer used for qSearch outputs (std-only build).
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn s(v: &str) -> J {
        J::Str(v.to_string())
    }

    // Pretty printer: client-facing report files are meant to be read.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    fn write_pretty(&self, out: &mut String, level: usize) {
        let pad = "  ".repeat(level + 1);
        let close = "  ".repeat(level);
        match self {
            J::Arr(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&pad);
                    item.write_pretty(out, level + 1);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&close);
                out.push(']');
            }
            J::Obj(members) if !members.is_empty() => {
                out.push_str("{\n");
                for (i, (k, v)) in members.iter().enumerate() {
                    out.push_str(&pad);
                    out.push_str(&esc(k));
                    out.push_str(": ");
                    v.write_pretty(out, level + 1);
                    if i + 1 < members.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&close);
                out.push('}');
            }
            other => out.push_str(&other.dump()),
        }
    }

    pub fn dump(&self) -> String {
        match self {
            J::Null => "null".to_string(),
            J::Bool(b) => b.to_string(),
            J::Num(n) => {
                if *n == n.trunc() && n.abs() < 9e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{}", n)
                }
            }
            J::Str(s) => esc(s),
            J::Arr(items) => {
                let inner: Vec<String> =
                    items.iter().map(|i| i.dump()).collect();
                format!("[{}]", inner.join(","))
            }
            J::Obj(members) => {
                let inner: Vec<String> = members
                    .iter()
                    .map(|(k, v)| format!("{}:{}", esc(k), v.dump()))
                    .collect();
                format!("{{{}}}", inner.join(","))
            }
        }
    }
}

// Minimal JSON reader for small input files (the inventory profile).
pub fn parse(text: &str) -> Option<J> {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0usize;
    let value = parse_value(&chars, &mut pos, 0)?;
    skip_ws(&chars, &mut pos);
    if pos == chars.len() {
        Some(value)
    } else {
        None
    }
}

fn skip_ws(c: &[char], pos: &mut usize) {
    while *pos < c.len() && c[*pos].is_whitespace() {
        *pos += 1;
    }
}

fn parse_string(c: &[char], pos: &mut usize) -> Option<String> {
    if c.get(*pos) != Some(&'"') {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        let ch = *c.get(*pos)?;
        *pos += 1;
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = *c.get(*pos)?;
                *pos += 1;
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' => {
                        let hex: String = c.get(*pos..*pos + 4)?.iter().collect();
                        *pos += 4;
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?).unwrap_or('\u{fffd}'));
                    }
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
}

fn parse_value(c: &[char], pos: &mut usize, depth: usize) -> Option<J> {
    if depth > 32 {
        return None;
    }
    skip_ws(c, pos);
    match *c.get(*pos)? {
        '"' => parse_string(c, pos).map(J::Str),
        '{' => {
            *pos += 1;
            let mut members = Vec::new();
            loop {
                skip_ws(c, pos);
                if c.get(*pos) == Some(&'}') {
                    *pos += 1;
                    return Some(J::Obj(members));
                }
                if !members.is_empty() {
                    if c.get(*pos) != Some(&',') {
                        return None;
                    }
                    *pos += 1;
                    skip_ws(c, pos);
                }
                let key = parse_string(c, pos)?;
                skip_ws(c, pos);
                if c.get(*pos) != Some(&':') {
                    return None;
                }
                *pos += 1;
                members.push((key, parse_value(c, pos, depth + 1)?));
            }
        }
        '[' => {
            *pos += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(c, pos);
                if c.get(*pos) == Some(&']') {
                    *pos += 1;
                    return Some(J::Arr(items));
                }
                if !items.is_empty() {
                    if c.get(*pos) != Some(&',') {
                        return None;
                    }
                    *pos += 1;
                }
                items.push(parse_value(c, pos, depth + 1)?);
            }
        }
        _ => {
            let start = *pos;
            while *pos < c.len() && !matches!(c[*pos], ',' | '}' | ']') && !c[*pos].is_whitespace() {
                *pos += 1;
            }
            let word: String = c[start..*pos].iter().collect();
            match word.as_str() {
                "true" => Some(J::Bool(true)),
                "false" => Some(J::Bool(false)),
                "null" => Some(J::Null),
                number => number.parse::<f64>().ok().map(J::Num),
            }
        }
    }
}

impl J {
    // Member of an object.
    pub fn member(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    // String member of an object; numbers and booleans are rendered as text.
    pub fn text(&self, key: &str) -> String {
        match self {
            J::Obj(members) => members
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| match v {
                    J::Str(s) => s.trim().to_string(),
                    J::Num(_) | J::Bool(_) => v.dump(),
                    _ => String::new(),
                })
                .unwrap_or_default(),
            _ => String::new(),
        }
    }
}

#[macro_export]
macro_rules! jobj {
    ($($k:expr => $v:expr),* $(,)?) => {
        $crate::json::J::Obj(vec![$(($k.to_string(), $v)),*])
    };
}
