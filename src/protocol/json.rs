//! Zero-dependency strict RFC 8259 JSON parser & serializer with exact 128-bit
//! integer preservation (never converts monetary amounts through `f64`).

use crate::domain::transfer::{TransferFlags, TransferInput, transfer_code};
use crate::error::{BankError, BankResult, ErrorCode};
use crate::types::FixedStr;
use std::borrow::Cow;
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

/// Zero-AST parsed `POST /v1/transfers` request shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTransferRequest {
    Batch(Vec<TransferInput>),
    SingleWithFee {
        principal: TransferInput,
        fee_transfer_id: u128,
    },
    Single(TransferInput),
}

/// Zero-AST strict RFC 8259 streaming parser for `POST /v1/transfers` JSON bodies.
///
/// Directly decodes `{"transfers": [...]}` batches, `apply_product_fee` requests, and
/// single transfers into [`TransferInput`] structs without allocating intermediate
/// `JsonValue` AST nodes or per-object `HashSet<String>`s on known keys, while
/// enforcing every N-06 hardening rule (duplicate-key rejection, `MAX_JSON_DEPTH`,
/// `MAX_JSON_NODES`, strict exact-integer `u128` validation, and UTF-16 surrogate checks).
pub fn parse_transfer_request_json(
    input: &str,
    max_batch_size: usize,
) -> BankResult<ParsedTransferRequest> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    parser.skip_ws();
    let res = parser.parse_transfer_request_root(max_batch_size)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(BankError::new(
            ErrorCode::InvalidInput,
            format!("unexpected trailing bytes in JSON at offset {}", parser.pos),
        ));
    }
    Ok(res)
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

    // ------------------------------------------------------------------------
    // Zero-AST Streaming Transfer Parser (Strict RFC 8259 + N-06 Parity)
    // ------------------------------------------------------------------------

    fn parse_str_cow(&mut self) -> BankResult<Cow<'a, str>> {
        if self.peek() != Some(b'"') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("expected JSON string at offset {}", self.pos),
            ));
        }
        let content_start = self.pos + 1;
        let mut p = content_start;
        while p < self.bytes.len() {
            let b = self.bytes[p];
            if b == b'"' {
                let s = std::str::from_utf8(&self.bytes[content_start..p]).map_err(|_| {
                    BankError::new(ErrorCode::InvalidInput, "invalid UTF-8 in JSON string")
                })?;
                self.pos = p + 1;
                return Ok(Cow::Borrowed(s));
            }
            if b == b'\\' {
                // Fall back to exact escape + UTF-16 surrogate pair decoder
                return self.parse_string().map(Cow::Owned);
            }
            if b < 0x20 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    "unescaped control character in JSON string",
                ));
            }
            p += 1;
        }
        Err(BankError::new(
            ErrorCode::InvalidInput,
            "unterminated JSON string",
        ))
    }

    fn consume_literal(&mut self, lit: &[u8]) -> BankResult<()> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("invalid JSON literal at offset {}", self.pos),
            ))
        }
    }

    fn parse_u128_ascii_str(key: &str, raw: &str) -> BankResult<u128> {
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

    fn parse_u128_streaming(&mut self, key: &str, allow_null: bool) -> BankResult<Option<u128>> {
        self.bump_node()?;
        self.skip_ws();
        match self.peek() {
            Some(b'n') if allow_null => {
                self.consume_literal(b"null")?;
                Ok(None)
            }
            Some(b'"') => {
                let s = self.parse_str_cow()?;
                Ok(Some(Self::parse_u128_ascii_str(key, &s)?))
            }
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        "leading zeros are forbidden in JSON numbers",
                    ));
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("field '{key}' must be an exact non-negative integer"),
                    ));
                }
                Ok(Some(0))
            }
            Some(b'1'..=b'9') => {
                let mut val: u128 = 0;
                while let Some(b @ b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                    val = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((b - b'0') as u128))
                        .ok_or_else(|| {
                            BankError::new(
                                ErrorCode::InvalidInput,
                                format!("field '{key}' is not a valid u128"),
                            )
                        })?;
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("field '{key}' must be an exact non-negative integer"),
                    ));
                }
                Ok(Some(val))
            }
            Some(b'-') => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be an exact non-negative integer"),
            )),
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be an unsigned integer or numeric string"),
            )),
            None => Err(BankError::new(
                ErrorCode::InvalidInput,
                "unexpected end of JSON input",
            )),
        }
    }

    fn parse_bool_streaming(&mut self, key: &str, default: bool) -> BankResult<bool> {
        self.bump_node()?;
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.consume_literal(b"null")?;
                Ok(default)
            }
            Some(b't') => {
                self.consume_literal(b"true")?;
                Ok(true)
            }
            Some(b'f') => {
                self.consume_literal(b"false")?;
                Ok(false)
            }
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be a boolean"),
            )),
            None => Err(BankError::new(
                ErrorCode::InvalidInput,
                "unexpected end of JSON input",
            )),
        }
    }

    fn parse_opt_str_streaming(&mut self, key: &str) -> BankResult<Option<Cow<'a, str>>> {
        self.bump_node()?;
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.consume_literal(b"null")?;
                Ok(None)
            }
            Some(b'"') => self.parse_str_cow().map(Some),
            Some(_) => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!("field '{key}' must be a string"),
            )),
            None => Err(BankError::new(
                ErrorCode::InvalidInput,
                "unexpected end of JSON input",
            )),
        }
    }

    fn skip_number(&mut self) -> BankResult<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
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
        Ok(())
    }

    /// Strictly validate and skip an arbitrary JSON value without building a `JsonValue` AST.
    fn skip_value(&mut self, depth: usize) -> BankResult<()> {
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
            b'n' => self.consume_literal(b"null"),
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'"' => {
                let _ = self.parse_str_cow()?;
                Ok(())
            }
            b'-' | b'0'..=b'9' => self.skip_number(),
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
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
            b'{' => {
                self.pos += 1;
                let mut seen_keys: HashSet<String> = HashSet::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            format!("expected string key in JSON object at offset {}", self.pos),
                        ));
                    }
                    let key = self.parse_str_cow()?;
                    if !seen_keys.insert(key.into_owned()) {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            "duplicate JSON object key",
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
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(BankError::new(
                                ErrorCode::InvalidInput,
                                format!(
                                    "expected ',' or '}}' in JSON object at offset {}",
                                    self.pos
                                ),
                            ));
                        }
                    }
                }
            }
            _ => Err(BankError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unexpected JSON token '{}' at offset {}",
                    b as char, self.pos
                ),
            )),
        }
    }

    fn register_transfer_key(
        key: &str,
        seen_mask: &mut u32,
        extra_keys: &mut Option<HashSet<String>>,
    ) -> BankResult<bool> {
        let bit: Option<u32> = match key {
            "id" => Some(1 << 0),
            "debit_account_id" => Some(1 << 1),
            "credit_account_id" => Some(1 << 2),
            "ledger_id" => Some(1 << 3),
            "amount" => Some(1 << 4),
            "pending_id" => Some(1 << 5),
            "timeout_secs" => Some(1 << 6),
            "code" => Some(1 << 7),
            "flags" => Some(1 << 8),
            "linked" => Some(1 << 9),
            "pending" => Some(1 << 10),
            "post_pending" => Some(1 << 11),
            "void_pending" => Some(1 << 12),
            "reversal" => Some(1 << 13),
            "balancing_debit" => Some(1 << 14),
            "bypass_min_balance" => Some(1 << 15),
            "memo" => Some(1 << 16),
            _ => None,
        };
        if let Some(mask_bit) = bit {
            if (*seen_mask & mask_bit) != 0 {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("duplicate JSON object key '{key}'"),
                ));
            }
            *seen_mask |= mask_bit;
            Ok(true)
        } else {
            let set = extra_keys.get_or_insert_with(HashSet::new);
            if !set.insert(key.to_string()) {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("duplicate JSON object key '{key}'"),
                ));
            }
            Ok(false)
        }
    }

    fn apply_known_transfer_value(
        &mut self,
        key: &str,
        b: &mut TransferFieldsBuilder,
    ) -> BankResult<()> {
        match key {
            "id" => {
                b.id = Some(self.parse_u128_streaming("id", false)?.unwrap());
            }
            "debit_account_id" => {
                b.debit_account_id = self
                    .parse_u128_streaming("debit_account_id", true)?
                    .unwrap_or(0);
            }
            "credit_account_id" => {
                b.credit_account_id = self
                    .parse_u128_streaming("credit_account_id", true)?
                    .unwrap_or(0);
            }
            "ledger_id" => {
                let v = self.parse_u128_streaming("ledger_id", true)?.unwrap_or(0);
                b.ledger_id = u32::try_from(v).map_err(|_| {
                    BankError::new(ErrorCode::InvalidInput, "field 'ledger_id' overflows u32")
                })?;
            }
            "amount" => {
                b.amount = self.parse_u128_streaming("amount", true)?.unwrap_or(0);
            }
            "pending_id" => {
                b.pending_id = self.parse_u128_streaming("pending_id", true)?.unwrap_or(0);
            }
            "timeout_secs" => {
                let v = self
                    .parse_u128_streaming("timeout_secs", true)?
                    .unwrap_or(0);
                b.timeout_secs = u32::try_from(v).map_err(|_| {
                    BankError::new(
                        ErrorCode::InvalidInput,
                        "field 'timeout_secs' overflows u32",
                    )
                })?;
            }
            "code" => {
                let v = self
                    .parse_u128_streaming("code", true)?
                    .unwrap_or(transfer_code::STANDARD as u128);
                b.code = u16::try_from(v).map_err(|_| {
                    BankError::new(ErrorCode::InvalidInput, "field 'code' overflows u16")
                })?;
            }
            "flags" => {
                let v = self.parse_u128_streaming("flags", true)?.unwrap_or(0);
                b.raw_flags = u32::try_from(v).map_err(|_| {
                    BankError::new(ErrorCode::InvalidInput, "field 'flags' overflows u32")
                })?;
            }
            "linked" => {
                if self.parse_bool_streaming("linked", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::LINKED);
                }
            }
            "pending" => {
                if self.parse_bool_streaming("pending", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::PENDING);
                }
            }
            "post_pending" => {
                if self.parse_bool_streaming("post_pending", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::POST_PENDING);
                }
            }
            "void_pending" => {
                if self.parse_bool_streaming("void_pending", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::VOID_PENDING);
                }
            }
            "reversal" => {
                if self.parse_bool_streaming("reversal", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::REVERSAL);
                }
            }
            "balancing_debit" => {
                if self.parse_bool_streaming("balancing_debit", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::BALANCING_DEBIT);
                }
            }
            "bypass_min_balance" => {
                if self.parse_bool_streaming("bypass_min_balance", false)? {
                    b.bool_flags = b.bool_flags.union(TransferFlags::BYPASS_MIN_BALANCE);
                }
            }
            "memo" => {
                if let Some(m) = self.parse_opt_str_streaming("memo")? {
                    b.memo = FixedStr::from_str_checked(&m)?;
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn parse_transfer_object(&mut self, depth: usize) -> BankResult<TransferInput> {
        if depth > MAX_JSON_DEPTH {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "JSON nesting depth exceeds maximum limit",
            ));
        }
        self.bump_node()?;
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "expected JSON object",
            ));
        }
        self.pos += 1;
        let mut seen_mask: u32 = 0;
        let mut extra_keys: Option<HashSet<String>> = None;
        let mut builder = TransferFieldsBuilder::default();

        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return builder.finish();
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected string key in JSON object at offset {}", self.pos),
                ));
            }
            let key = self.parse_str_cow()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected ':' in JSON object at offset {}", self.pos),
                ));
            }
            self.pos += 1;
            if Self::register_transfer_key(&key, &mut seen_mask, &mut extra_keys)? {
                self.apply_known_transfer_value(&key, &mut builder)?;
            } else {
                self.skip_value(depth + 1)?;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return builder.finish();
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

    fn parse_transfers_array(
        &mut self,
        max_batch_size: usize,
        depth: usize,
    ) -> BankResult<Vec<TransferInput>> {
        self.bump_node()?;
        self.skip_ws();
        if self.peek() != Some(b'[') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "expected JSON array",
            ));
        }
        self.pos += 1;
        let mut items = Vec::with_capacity(64.min(max_batch_size));
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            if items.len() >= max_batch_size {
                return Err(BankError::new(
                    ErrorCode::BatchTooLarge,
                    format!(
                        "batch size {} exceeds MAX_TRANSFER_BATCH_SIZE ({max_batch_size})",
                        items.len() + 1
                    ),
                ));
            }
            items.push(self.parse_transfer_object(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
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

    fn parse_transfer_request_root(
        &mut self,
        max_batch_size: usize,
    ) -> BankResult<ParsedTransferRequest> {
        self.bump_node()?;
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err(BankError::new(
                ErrorCode::InvalidInput,
                "expected JSON object",
            ));
        }
        self.pos += 1;
        let mut seen_mask: u32 = 0;
        let mut extra_keys: Option<HashSet<String>> = None;
        let mut builder = TransferFieldsBuilder::default();
        let mut batch_items: Option<Vec<TransferInput>> = None;
        let mut apply_product_fee = false;
        let mut fee_transfer_id: Option<u128> = None;
        let mut deferred_single_err: Option<BankError> = None;
        let mut deferred_fee_err: Option<BankError> = None;

        const BIT_TRANSFERS: u32 = 1 << 17;
        const BIT_APPLY_FEE: u32 = 1 << 18;
        const BIT_FEE_ID: u32 = 1 << 19;

        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedTransferRequest::Single(builder.finish()?));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected string key in JSON object at offset {}", self.pos),
                ));
            }
            let key = self.parse_str_cow()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(BankError::new(
                    ErrorCode::InvalidInput,
                    format!("expected ':' in JSON object at offset {}", self.pos),
                ));
            }
            self.pos += 1;
            match key.as_ref() {
                "transfers" => {
                    if (seen_mask & BIT_TRANSFERS) != 0 {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            "duplicate JSON object key 'transfers'",
                        ));
                    }
                    seen_mask |= BIT_TRANSFERS;
                    batch_items = Some(self.parse_transfers_array(max_batch_size, 1)?);
                }
                "apply_product_fee" => {
                    if (seen_mask & BIT_APPLY_FEE) != 0 {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            "duplicate JSON object key 'apply_product_fee'",
                        ));
                    }
                    seen_mask |= BIT_APPLY_FEE;
                    let val_start = self.pos;
                    let saved_nodes = self.nodes;
                    match self.parse_bool_streaming("apply_product_fee", false) {
                        Ok(v) => apply_product_fee = v,
                        Err(e) => {
                            self.pos = val_start;
                            self.nodes = saved_nodes;
                            self.skip_value(1)?;
                            if deferred_single_err.is_none() {
                                deferred_single_err = Some(e);
                            }
                        }
                    }
                }
                "fee_transfer_id" => {
                    if (seen_mask & BIT_FEE_ID) != 0 {
                        return Err(BankError::new(
                            ErrorCode::InvalidInput,
                            "duplicate JSON object key 'fee_transfer_id'",
                        ));
                    }
                    seen_mask |= BIT_FEE_ID;
                    let val_start = self.pos;
                    let saved_nodes = self.nodes;
                    match self.parse_u128_streaming("fee_transfer_id", false) {
                        Ok(v) => fee_transfer_id = v,
                        Err(e) => {
                            self.pos = val_start;
                            self.nodes = saved_nodes;
                            self.skip_value(1)?;
                            if deferred_fee_err.is_none() {
                                deferred_fee_err = Some(e);
                            }
                        }
                    }
                }
                _ => {
                    if Self::register_transfer_key(&key, &mut seen_mask, &mut extra_keys)? {
                        let val_start = self.pos;
                        let saved_nodes = self.nodes;
                        if let Err(e) = self.apply_known_transfer_value(&key, &mut builder) {
                            self.pos = val_start;
                            self.nodes = saved_nodes;
                            self.skip_value(1)?;
                            if deferred_single_err.is_none() {
                                deferred_single_err = Some(e);
                            }
                        }
                    } else {
                        self.skip_value(1)?;
                    }
                }
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(BankError::new(
                        ErrorCode::InvalidInput,
                        format!("expected ',' or '}}' in JSON object at offset {}", self.pos),
                    ));
                }
            }
        }

        if let Some(items) = batch_items {
            return Ok(ParsedTransferRequest::Batch(items));
        }
        if let Some(e) = deferred_single_err {
            return Err(e);
        }
        let principal = builder.finish()?;
        if apply_product_fee {
            if let Some(e) = deferred_fee_err {
                return Err(e);
            }
            let fee_id = fee_transfer_id.ok_or_else(|| {
                BankError::new(
                    ErrorCode::InvalidInput,
                    "missing required integer field 'fee_transfer_id'",
                )
            })?;
            Ok(ParsedTransferRequest::SingleWithFee {
                principal,
                fee_transfer_id: fee_id,
            })
        } else {
            Ok(ParsedTransferRequest::Single(principal))
        }
    }
}

struct TransferFieldsBuilder {
    id: Option<u128>,
    debit_account_id: u128,
    credit_account_id: u128,
    ledger_id: u32,
    amount: u128,
    pending_id: u128,
    timeout_secs: u32,
    code: u16,
    raw_flags: u32,
    bool_flags: TransferFlags,
    memo: FixedStr<64>,
}

impl Default for TransferFieldsBuilder {
    fn default() -> Self {
        Self {
            id: None,
            debit_account_id: 0,
            credit_account_id: 0,
            ledger_id: 0,
            amount: 0,
            pending_id: 0,
            timeout_secs: 0,
            code: transfer_code::STANDARD,
            raw_flags: 0,
            bool_flags: TransferFlags::NONE,
            memo: FixedStr::empty(),
        }
    }
}

impl TransferFieldsBuilder {
    fn finish(self) -> BankResult<TransferInput> {
        let id = self.id.ok_or_else(|| {
            BankError::new(
                ErrorCode::InvalidInput,
                "missing required integer field 'id'",
            )
        })?;
        Ok(TransferInput {
            id,
            debit_account_id: self.debit_account_id,
            credit_account_id: self.credit_account_id,
            ledger_id: self.ledger_id,
            amount: self.amount,
            pending_id: self.pending_id,
            timeout_secs: self.timeout_secs,
            code: self.code,
            flags: TransferFlags::from_bits(self.raw_flags).union(self.bool_flags),
            memo: self.memo,
        })
    }
}

/// Fast allocation-minimal JSON string builder.
pub struct JsonWriter {
    buf: String,
}

impl JsonWriter {
    pub fn new() -> Self {
        Self::with_capacity(256)
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap),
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

    #[test]
    fn test_streaming_transfer_request_parser_parity_and_hardening() {
        // 1. Batch with mixed numeric & string u128, bool flags, bitmask flags, escaped memo, unknown field
        let batch_json = r#"{"transfers":[
            {"id":"340282366920938463463374607431768211455","debit_account_id":10,"credit_account_id":"20","ledger_id":1,"amount":500,"linked":true,"memo":"hi \"ok\"\n1","extra":{"a":[1,true,null]}},
            {"id":2,"debit_account_id":20,"credit_account_id":30,"ledger_id":1,"amount":250,"flags":2,"pending":true,"memo":null}
        ]}"#;
        let parsed = parse_transfer_request_json(batch_json, 100).unwrap();
        let ParsedTransferRequest::Batch(items) = parsed else {
            panic!("expected Batch");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, u128::MAX);
        assert_eq!(items[0].debit_account_id, 10);
        assert_eq!(items[0].credit_account_id, 20);
        assert_eq!(items[0].amount, 500);
        assert!(items[0].flags.contains(TransferFlags::LINKED));
        assert_eq!(items[0].memo.as_str(), "hi \"ok\"\n1");
        assert_eq!(items[1].id, 2);
        assert!(items[1].flags.contains(TransferFlags::PENDING));
        assert_eq!(items[1].memo.as_str(), "");

        // 2. SingleWithFee
        let fee_json = r#"{"id":9,"debit_account_id":1,"credit_account_id":2,"ledger_id":1,"amount":1000,"apply_product_fee":true,"fee_transfer_id":"10"}"#;
        let parsed_fee = parse_transfer_request_json(fee_json, 100).unwrap();
        assert!(matches!(
            parsed_fee,
            ParsedTransferRequest::SingleWithFee {
                fee_transfer_id: 10,
                ..
            }
        ));

        // 3. Hardening: duplicate key (known & unknown), leading zero, negative, float, BatchTooLarge
        assert_eq!(
            parse_transfer_request_json(r#"{"id":1,"id":2}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"id":1,"x":1,"x":2}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"id":01}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"id":1,"amount":-5}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"id":1,"amount":1.5}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"transfers":[{"id":1},{"id":2},{"id":3}]}"#, 2)
                .unwrap_err()
                .code,
            ErrorCode::BatchTooLarge
        );

        // 4. Key-order independence & AST parity for sibling root fields
        for src in [
            r#"{"id":"batch-req-uuid","transfers":[{"id":1}]}"#,
            r#"{"transfers":[{"id":1}],"id":"batch-req-uuid"}"#,
            r#"{"apply_product_fee":"bad","transfers":[{"id":1}]}"#,
            r#"{"transfers":[{"id":1}],"apply_product_fee":"bad"}"#,
            r#"{"fee_transfer_id":"bad","transfers":[{"id":1}]}"#,
            r#"{"transfers":[{"id":1}],"fee_transfer_id":"bad"}"#,
        ] {
            let res = parse_transfer_request_json(src, 10).unwrap();
            assert!(matches!(res, ParsedTransferRequest::Batch(v) if v.len() == 1 && v[0].id == 1));
        }
        assert!(matches!(
            parse_transfer_request_json(r#"{"id":1,"apply_product_fee":false,"fee_transfer_id":""}"#, 10)
                .unwrap(),
            ParsedTransferRequest::Single(t) if t.id == 1
        ));
        assert_eq!(
            parse_transfer_request_json(
                r#"{"id":1,"apply_product_fee":true,"fee_transfer_id":""}"#,
                10
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        // Duplicate root key & malformed syntax STILL rejected even on batch envelopes
        assert_eq!(
            parse_transfer_request_json(r#"{"id":"a","id":"b","transfers":[{"id":1}]}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_transfer_request_json(r#"{"id":bad_syntax,"transfers":[{"id":1}]}"#, 10)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
