use std::collections::BTreeMap;
use std::str::FromStr;

use crate::bigint::BigInt;
use crate::sha256::{has_bidi_or_nul, sha256_hex};

pub const MAX_JSON_DEPTH: usize = 96;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(BigInt),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        if let Self::Obj(m) = self {
            Some(m)
        } else {
            None
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        if let Self::Arr(a) = self {
            Some(a)
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        if let Self::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }

    pub fn as_bigint(&self) -> Option<BigInt> {
        match self {
            Self::Num(n) => Some(n.clone()),
            Self::Str(s) => BigInt::from_str(s).ok(),
            _ => None,
        }
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Num(n) => out.push_str(&n.to_string()),
            Self::Str(s) => write_escaped_ascii(s, out),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_ascii(k, out);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

pub fn write_escaped_ascii(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if (0x20..=0x7E).contains(&code) => out.push(ch),
            _ if code <= 0xFFFF => out.push_str(&format!("\\u{code:04x}")),
            _ => {
                let adj = code - 0x10000;
                let hi = 0xD800 + (adj >> 10);
                let lo = 0xDC00 + (adj & 0x3FF);
                out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
            }
        }
    }
    out.push('"');
}

pub fn seal_receipt(mut core: BTreeMap<String, JsonVal>) -> JsonVal {
    let canonical = JsonVal::Obj(core.clone()).to_canonical_json();
    let digest = sha256_hex(canonical.as_bytes());
    core.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
    JsonVal::Obj(core)
}

fn validate_parsed_str(out: String) -> Result<String, String> {
    if has_bidi_or_nul(&out) {
        Err("REJECTED_BIDI_OR_NUL".to_string())
    } else {
        Ok(out)
    }
}

pub struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    pub fn parse_root(&mut self) -> Result<JsonVal, String> {
        let val = self.parse_val(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON value".to_string());
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("AST_DEPTH_CAP_EXCEEDED".to_string());
        }
        let Some(b) = self.peek() else {
            return Err("unexpected EOF".to_string());
        };
        self.dispatch_token(b, depth)
    }

    fn dispatch_token(&mut self, b: u8, depth: usize) -> Result<JsonVal, String> {
        const OPEN_BRACE: u8 = 123;
        const OPEN_BRACKET: u8 = 91;
        if b == OPEN_BRACE {
            return self.parse_obj(depth + 1);
        }
        if b == OPEN_BRACKET {
            return self.parse_arr(depth + 1);
        }
        self.parse_primitive(b)
    }

    fn parse_primitive(&mut self, b: u8) -> Result<JsonVal, String> {
        if b == b'"' {
            return self.parse_str().map(JsonVal::Str);
        }
        if b == b't' || b == b'f' {
            return self.parse_bool();
        }
        if b == b'n' {
            return self.parse_null();
        }
        if b == b'-' || b.is_ascii_digit() {
            return self.parse_num();
        }
        Err("invalid JSON value".to_string())
    }

    fn parse_null(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonVal::Null)
        } else {
            Err("invalid null".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonVal::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonVal::Bool(false))
        } else {
            Err("invalid boolean".to_string())
        }
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        BigInt::from_str(s).map(JsonVal::Num)
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return validate_parsed_str(out);
            }
            self.append_str_chunk(b, &mut out)?;
        }
        Err("unterminated string".to_string())
    }

    fn append_str_chunk(&mut self, first: u8, out: &mut String) -> Result<(), String> {
        if first == b'\\' {
            let esc = *self.bytes.get(self.pos).ok_or("eof in escape")?;
            self.pos += 1;
            out.push(self.decode_escape(esc)?);
            return Ok(());
        }
        let start = self.pos - 1;
        while self.pos < self.bytes.len()
            && self.bytes[self.pos] != b'"'
            && self.bytes[self.pos] != b'\\'
        {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        out.push_str(slice);
        Ok(())
    }

    fn decode_escape(&mut self, esc: u8) -> Result<char, String> {
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\x08'),
            b'f' => Ok('\x0c'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let end = self.pos + 4;
                let hex = self.bytes.get(self.pos..end).ok_or("short unicode escape")?;
                self.pos = end;
                let s = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
                let code = u32::from_str_radix(s, 16).map_err(|e| e.to_string())?;
                char::from_u32(code).ok_or_else(|| "invalid unicode codepoint".to_string())
            }
            _ => Err("unsupported escape".to_string()),
        }
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err("expected object key string".to_string());
            }
            let key = self.parse_str()?;
            if self.peek() != Some(b':') {
                return Err("expected ':' after key".to_string());
            }
            self.pos += 1;
            let val = self.parse_val(depth)?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}
