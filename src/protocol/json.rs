//! Zero-dependency strict RFC 8259 JSON parser & serializer with exact 128-bit
//! integer preservation (never converts monetary amounts through `f64`).

use crate::error::{BankError, BankResult, ErrorCode};
use std::collections::HashSet;

const MAX_JSON_DEPTH: usize = 64;
/// Hard cap on total parsed JSON AST nodes per document to defeat 34x memory
/// amplification attacks (`[0,0,0,...]`, N-06).
const MAX_JSON_NODES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Stored as exact raw ASCII numeric token so `u128`/`i128` never loses precision.
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_object(&self) -> BankResult<&[(String, JsonValue)]> {
        match self {
            Self::Object(pairs) => Ok(pairs),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                "expected JSON object",
            )),
        }
    }

    pub fn as_array(&self) -> BankResult<&[JsonValue]> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                "expected JSON array",
            )),
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        if let Self::Object(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    pub fn get_str(&self, key: &str) -> BankResult<&str> {
        match self.get(key) {
            Some(Self::String(s)) => Ok(s.as_str()),
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be a string"),
            )),
            None => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("missing required field '{key}'"),
            )),
        }
    }

    pub fn get_opt_str(&self, key: &str) -> BankResult<Option<&str>> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(None),
            Some(Self::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be a string"),
            )),
        }
    }

    pub fn get_bool(&self, key: &str, default: bool) -> BankResult<bool> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(default),
            Some(Self::Bool(b)) => Ok(*b),
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be a boolean"),
            )),
        }
    }

    /// Parse exact `u128` from either a JSON integer token or a decimal string token.
    pub fn get_u128(&self, key: &str) -> BankResult<u128> {
        let Some(val) = self.get(key) else {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("missing required integer field '{key}'"),
            ));
        };
        parse_u128_value(key, val)
    }

    pub fn get_opt_u128(&self, key: &str) -> BankResult<Option<u128>> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(None),
            Some(v) => parse_u128_value(key, v).map(Some),
        }
    }

    pub fn get_u64_or(&self, key: &str, default: u64) -> BankResult<u64> {
        match self.get_opt_u128(key)? {
            None => Ok(default),
            Some(v) => u64::try_from(v).map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("field '{key}' overflows u64"),
                )
            }),
        }
    }

    pub fn get_u32(&self, key: &str) -> BankResult<u32> {
        let v = self.get_u128(key)?;
        u32::try_from(v).map_err(|_| {
            BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' overflows u32"),
            )
        })
    }

    pub fn get_u32_or(&self, key: &str, default: u32) -> BankResult<u32> {
        match self.get_opt_u128(key)? {
            None => Ok(default),
            Some(v) => u32::try_from(v).map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("field '{key}' overflows u32"),
                )
            }),
        }
    }

    pub fn get_u16_or(&self, key: &str, default: u16) -> BankResult<u16> {
        match self.get_opt_u128(key)? {
            None => Ok(default),
            Some(v) => u16::try_from(v).map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("field '{key}' overflows u16"),
                )
            }),
        }
    }

    pub fn get_u8_or(&self, key: &str, default: u8) -> BankResult<u8> {
        match self.get_opt_u128(key)? {
            None => Ok(default),
            Some(v) => u8::try_from(v).map_err(|_| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    format!("field '{key}' overflows u8"),
                )
            }),
        }
    }
}

fn parse_u128_value(key: &str, val: &JsonValue) -> BankResult<u128> {
    let raw = match val {
        JsonValue::Number(s) | JsonValue::String(s) => s.as_str(),
        _ => {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be an unsigned integer or numeric string"),
            ));
        }
    };
    // Strictly ASCII digits only (rejects `+100`, `-1`, decimals, whitespace, N-06)
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("field '{key}' must be an exact non-negative integer, got '{raw}'"),
        ));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("field '{key}' must not have leading zeros, got '{raw}'"),
        ));
    }
    raw.parse::<u128>().map_err(|_| {
        BankError::new(
            ErrorCode::InvalidInput,
            format!("field '{key}' is not a valid u128: '{raw}'"),
        )
    })
}

/// Parse UTF-8 JSON text into [`JsonValue`] (strict RFC 8259, N-06).
pub fn parse_json(input: &str) -> BankResult<JsonValue> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("unexpected trailing bytes in JSON at offset {}", parser.pos),
        ));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump_node(&mut self) -> BankResult<()> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "JSON document exceeds maximum AST node budget",
            ));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> BankResult<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "JSON nesting depth exceeds maximum limit",
            ));
        }
        self.bump_node()?;
        self.skip_ws();
        let b = self.peek().ok_or_else(|| {
            BankError::new(ErrorCode::InvalidInput, "unexpected end of JSON input")
        })?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unexpected JSON token '{}' at offset {}",
                    b as char, self.pos
                ),
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], out: JsonValue) -> BankResult<JsonValue> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid JSON literal at offset {}", self.pos),
            ))
        }
    }

    fn read_hex_u16(&mut self) -> BankResult<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "truncated \\uXXXX escape",
            ));
        }
        let slice = &self.bytes[self.pos..self.pos + 4];
        // Strictly 4 ASCII hex digits (rejects `\u+041`, N-06)
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "invalid hex digit in \\uXXXX escape",
            ));
        }
        let hex = std::str::from_utf8(slice).unwrap();
        let code = u16::from_str_radix(hex, 16)
            .map_err(|_| BankError::new(ErrorCode::InvalidInput, "invalid hex escape"))?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> BankResult<String> {
        self.pos += 1; // skip opening '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or_else(|| {
                        BankError::new(
                            ErrorCode::InvalidInput,
                            "unterminated escape in JSON string",
                        )
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.read_hex_u16()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High UTF-16 surrogate — MUST be followed by `\u` + low surrogate (N-06)
                                if self.pos + 2 > self.bytes.len()
                                    || self.bytes[self.pos] != b'\\'
                                    || self.bytes[self.pos + 1] != b'u'
                                {
                                    return Err(BankError::new(
                                        ErrorCode::InvalidInput,
                                        "unpaired high UTF-16 surrogate in JSON string",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.read_hex_u16()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(BankError::new(
                                        ErrorCode::InvalidInput,
                                        "invalid low UTF-16 surrogate in JSON string",
                                    ));
                                }
                                let scalar = 0x1_0000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    BankError::new(
                                        ErrorCode::InvalidInput,
                                        "invalid surrogate pair scalar",
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(BankError::new(
                                    ErrorCode::InvalidInput,
                                    "unpaired low UTF-16 surrogate in JSON string",
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    BankError::new(
                                        ErrorCode::InvalidInput,
                                        "invalid unicode scalar",
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(BankError::new(
                                ErrorCode::InvalidInput,
                                format!("invalid JSON escape '\\{}'", esc as char),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "unescaped control character in JSON string",
                    ));
                }
                _ => {
                    // Preserve multi-byte UTF-8 sequence cleanly
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len()
                        && self.bytes[end] != b'"'
                        && self.bytes[end] != b'\\'
                        && self.bytes[end] >= 0x20
                    {
                        end += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..end]).map_err(|_| {
                        BankError::new(ErrorCode::InvalidInput, "invalid UTF-8 in JSON string")
                    })?;
                    out.push_str(chunk);
                    self.pos = end;
                }
            }
        }
        Err(BankError::new(
            ErrorCode::InvalidInput,
            "unterminated JSON string",
        ))
    }

    fn parse_number(&mut self) -> BankResult<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // RFC 8259 strict integer part: either single '0' OR [1-9][0-9]* (no leading zeros, N-06)
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "leading zeros are forbidden in JSON numbers",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "invalid JSON number",
                ));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "invalid decimal fraction in JSON number",
                ));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "invalid exponent in JSON number",
                ));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .to_string();
        Ok(JsonValue::Number(s))
    }

    fn parse_array(&mut self, depth: usize) -> BankResult<JsonValue> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("expected ',' or ']' in JSON array at offset {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> BankResult<JsonValue> {
        self.pos += 1; // skip '{'
        let mut pairs = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected string key in JSON object at offset {}", self.pos),
                ));
            }
            let key = self.parse_string()?;
            // CRITICAL (N-06): Reject duplicate keys to prevent first-wins vs last-wins WAF bypass!
            if !seen_keys.insert(key.clone()) {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("duplicate JSON object key '{key}'"),
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected ':' in JSON object at offset {}", self.pos),
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(pairs));
                }
                _ => {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("expected ',' or '}}' in JSON object at offset {}", self.pos),
                    ));
                }
            }
        }
    }
}

/// Fast allocation-minimal JSON string builder.
pub struct JsonWriter {
    buf: String,
}

impl JsonWriter {
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(256),
        }
    }

    pub fn into_string(self) -> String {
        self.buf
    }

    pub fn push_raw(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    pub fn push_char(&mut self, c: char) {
        self.buf.push(c);
    }

    pub fn push_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    use std::fmt::Write;
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    pub fn push_key(&mut self, key: &str, comma: bool) {
        if comma {
            self.buf.push(',');
        }
        self.push_str(key);
        self.buf.push(':');
    }

    pub fn kv_str(&mut self, key: &str, val: &str, comma: bool) {
        self.push_key(key, comma);
        self.push_str(val);
    }

    pub fn kv_u128_str(&mut self, key: &str, val: u128, comma: bool) {
        use std::fmt::Write;
        self.push_key(key, comma);
        self.buf.push('"');
        let _ = write!(self.buf, "{val}");
        self.buf.push('"');
    }

    pub fn kv_i128_str(&mut self, key: &str, val: i128, comma: bool) {
        use std::fmt::Write;
        self.push_key(key, comma);
        self.buf.push('"');
        let _ = write!(self.buf, "{val}");
        self.buf.push('"');
    }

    pub fn kv_u64(&mut self, key: &str, val: u64, comma: bool) {
        use std::fmt::Write;
        self.push_key(key, comma);
        let _ = write!(self.buf, "{val}");
    }

    pub fn kv_u32(&mut self, key: &str, val: u32, comma: bool) {
        use std::fmt::Write;
        self.push_key(key, comma);
        let _ = write!(self.buf, "{val}");
    }

    pub fn kv_bool(&mut self, key: &str, val: bool, comma: bool) {
        self.push_key(key, comma);
        self.buf.push_str(if val { "true" } else { "false" });
    }
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_parse_exact_u128_and_escapes() {
        let src = r#"{"id": 340282366920938463463374607431768211455, "amt": "100000000000000000000", "memo": "hi\n\"bank\"", "ok": true}"#;
        let v = parse_json(src).unwrap();
        assert_eq!(v.get_u128("id").unwrap(), u128::MAX);
        assert_eq!(v.get_u128("amt").unwrap(), 100_000_000_000_000_000_000u128);
        assert_eq!(v.get_str("memo").unwrap(), "hi\n\"bank\"");
        assert!(v.get_bool("ok", false).unwrap());
    }
}
