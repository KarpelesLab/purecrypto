//! A small, strict JSON parser and serializer (RFC 8259) for JOSE headers
//! and JWKs.
//!
//! It accepts exactly the RFC 8259 grammar: objects, arrays, strings with
//! the standard escapes (including `\uXXXX` with UTF-16 surrogate pairs),
//! numbers, `true`, `false` and `null`, separated by the four JSON
//! whitespace characters. It rejects duplicate object member names (RFC 7515
//! §5.2 step 2 / RFC 7516 §5.2 step 4 require it for headers; a duplicate is
//! also an obvious vector for parser-differential attacks), unescaped control
//! characters, lone surrogates, trailing data, nesting deeper than
//! [`MAX_DEPTH`] and objects with more than [`MAX_MEMBERS`] members. The
//! parser is recursive, so the depth cap is what bounds stack use on
//! hostile input; the member cap keeps every per-object check linear-ish.
//!
//! Numbers are kept as their validated source text ([`Number`]); the only
//! numeric header parameter JOSE defines (`p2c`) is a non-negative integer,
//! and keeping the text avoids any float rounding question.
//!
//! A parsed text may hold secrets (the private members of a JWK), so
//! [`Value`] and [`Object`] implement [`Zeroize`], the parser's scratch
//! buffers are wiped when parsing fails part-way, and every string is
//! decoded into a buffer of its final size so no copy is left behind by
//! reallocation. For the same reason the serializer measures its output
//! before it allocates.

use super::Error;
use crate::zeroize::{Zeroize, Zeroizing};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

/// Maximum nesting depth of arrays/objects the parser accepts.
pub const MAX_DEPTH: usize = 32;

/// Maximum number of members the parser accepts in one object. JOSE
/// headers and JWKs have a few dozen at most; the bound keeps the
/// duplicate-name check and header lookups cheap on hostile input.
pub const MAX_MEMBERS: usize = 4096;

/// A JSON number, kept as its validated source text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Number(String);

impl Number {
    /// The number's source text (e.g. `"1300819380"`, `"-1.5e3"`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value as a `u64` when the text is a plain non-negative integer
    /// (no sign, fraction or exponent) that fits.
    pub fn as_u64(&self) -> Option<u64> {
        if self.0.is_empty() || !self.0.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.0.parse().ok()
    }

    /// Builds a number from a `u64`.
    pub fn from_u64(v: u64) -> Self {
        Number(alloc::format!("{v}"))
    }
}

/// A JSON object: an ordered list of `(name, value)` members with unique
/// names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Object(Vec<(String, Value)>);

impl Object {
    /// An empty object.
    pub fn new() -> Self {
        Object(Vec::new())
    }

    /// The value of member `name`, if present.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// The string value of member `name`; `None` when absent.
    /// `Err(Malformed)` when present but not a string.
    pub fn get_str(&self, name: &str) -> Result<Option<&str>, Error> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(Error::Malformed),
        }
    }

    /// The string value of member `name`, required.
    pub fn require_str(&self, name: &str) -> Result<&str, Error> {
        self.get_str(name)?.ok_or(Error::Malformed)
    }

    /// The object value of member `name`; `None` when absent, `Err` when
    /// present but not an object.
    pub fn get_object(&self, name: &str) -> Result<Option<&Object>, Error> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Object(o)) => Ok(Some(o)),
            Some(_) => Err(Error::Malformed),
        }
    }

    /// The array value of member `name`; `None` when absent, `Err` when
    /// present but not an array.
    pub fn get_array(&self, name: &str) -> Result<Option<&[Value]>, Error> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Array(a)) => Ok(Some(a)),
            Some(_) => Err(Error::Malformed),
        }
    }

    /// Whether member `name` exists.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Appends a member. Returns `Err(Malformed)` if `name` already exists.
    /// Each call scans the existing members, which suits the small objects
    /// of JOSE headers; building a large object this way is quadratic (the
    /// parser checks a whole object's names at once instead).
    pub fn insert(&mut self, name: &str, value: Value) -> Result<(), Error> {
        if self.contains(name) {
            return Err(Error::Malformed);
        }
        self.0.push((String::from(name), value));
        Ok(())
    }

    /// `Err(Malformed)` when a member name repeats.
    fn check_unique(&self) -> Result<(), Error> {
        sort_unique(&mut self.names().collect::<Vec<_>>())
    }

    /// The member names, in order.
    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    /// Appends a string member (see [`insert`](Self::insert)).
    pub fn insert_str(&mut self, name: &str, value: &str) -> Result<(), Error> {
        self.insert(name, Value::String(String::from(value)))
    }

    /// Iterates over the members in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Number of members.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the object has no members.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Serializes the object as compact JSON, into a single allocation of
    /// the exact size.
    pub fn to_json(&self) -> String {
        serialize(|out| write_object(self, out))
    }
}

/// Sorts `names`, returning `Err(Malformed)` when one repeats. This is
/// `O(n log n)`, where comparing every pair would let hostile input buy
/// `O(n²)` work.
pub(super) fn sort_unique(names: &mut [&str]) -> Result<(), Error> {
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object.
    Object(Object),
}

impl Value {
    /// The string payload of a `Value::String`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The object payload of a `Value::Object`.
    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Serializes the value as compact JSON, into a single allocation of
    /// the exact size.
    pub fn to_json(&self) -> String {
        serialize(|out| write_value(self, out))
    }
}

impl Zeroize for Value {
    /// Wipes every string (and number text) the value holds, recursively,
    /// and leaves `Null`.
    fn zeroize(&mut self) {
        match self {
            Value::Null | Value::Bool(_) => {}
            Value::Number(n) => n.0.zeroize(),
            Value::String(s) => s.zeroize(),
            Value::Array(a) => a.zeroize(),
            Value::Object(o) => o.zeroize(),
        }
        *self = Value::Null;
    }
}

impl Zeroize for Object {
    /// Wipes every member name and value, recursively, and empties the
    /// object.
    fn zeroize(&mut self) {
        for (name, value) in &mut self.0 {
            name.zeroize();
            value.zeroize();
        }
        // What the buffer still holds is empty strings and `Null`s, no
        // secret, so clearing is enough.
        self.0.clear();
    }
}

/// Parses a complete JSON text (any value, surrounded by optional
/// whitespace).
pub fn parse(text: &str) -> Result<Value, Error> {
    let mut p = Parser {
        s: text.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let mut v = p.value(0)?;
    p.skip_ws();
    if p.pos != p.s.len() {
        v.zeroize();
        return Err(Error::Json);
    }
    Ok(v)
}

/// Parses a JSON text that must be an object.
pub fn parse_object(text: &str) -> Result<Object, Error> {
    match parse(text)? {
        Value::Object(o) => Ok(o),
        _ => Err(Error::Json),
    }
}

/// Parses UTF-8 bytes as a JSON object.
pub fn parse_object_bytes(bytes: &[u8]) -> Result<Object, Error> {
    let text = core::str::from_utf8(bytes).map_err(|_| Error::Json)?;
    parse_object(text)
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn expect(&mut self, lit: &[u8]) -> Result<(), Error> {
        if self.s[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(Error::Json)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        match self.peek().ok_or(Error::Json)? {
            b'{' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::Json);
                }
                self.pos += 1;
                self.object(depth + 1).map(Value::Object)
            }
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::Json);
                }
                self.pos += 1;
                self.array(depth + 1).map(Value::Array)
            }
            b'"' => {
                self.pos += 1;
                self.string().map(Value::String)
            }
            b't' => self.expect(b"true").map(|()| Value::Bool(true)),
            b'f' => self.expect(b"false").map(|()| Value::Bool(false)),
            b'n' => self.expect(b"null").map(|()| Value::Null),
            b'-' | b'0'..=b'9' => self.number().map(Value::Number),
            _ => Err(Error::Json),
        }
    }

    /// Parses the members of an object; the opening brace has been
    /// consumed. The members are collected unchecked and wiped if the
    /// object fails part-way through (a JWK's private members may already
    /// be among them).
    fn object(&mut self, depth: usize) -> Result<Object, Error> {
        let mut obj = Zeroizing::new(Object::new());
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Object::new());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(Error::Json);
            }
            self.pos += 1;
            let name = self.string()?;
            self.skip_ws();
            self.expect(b":")?;
            self.skip_ws();
            let value = self.value(depth)?;
            if obj.len() >= MAX_MEMBERS {
                return Err(Error::Json);
            }
            obj.0.push((name, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    // Duplicate member names are rejected (Error::Json, not
                    // Malformed: the text is not an acceptable JSON text
                    // for us). Checked once for the whole object so that a
                    // large one costs `n log n`, not `n²`.
                    obj.check_unique().map_err(|_| Error::Json)?;
                    return Ok(core::mem::take(&mut *obj));
                }
                _ => return Err(Error::Json),
            }
        }
    }

    /// Parses the items of an array; the opening bracket has been
    /// consumed. Wiped on failure, like [`object`](Self::object).
    fn array(&mut self, depth: usize) -> Result<Vec<Value>, Error> {
        let mut items = Zeroizing::new(Vec::new());
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Vec::new());
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(core::mem::take(&mut *items));
                }
                _ => return Err(Error::Json),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let h = self.s.get(self.pos..self.pos + 4).ok_or(Error::Json)?;
        let mut v = 0u32;
        for &c in h {
            let d = (c as char).to_digit(16).ok_or(Error::Json)?;
            v = (v << 4) | d;
        }
        self.pos += 4;
        Ok(v)
    }

    /// Parses the body of a string; the opening quote has been consumed.
    /// The text is decoded into a buffer sized to the raw span (no escape
    /// decodes to more bytes than it spans), so the buffer is never
    /// reallocated and no unwiped partial copy of a secret is left behind;
    /// it is wiped if the string turns out malformed.
    fn string(&mut self) -> Result<String, Error> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.raw_string_len()));
        loop {
            let c = self.peek().ok_or(Error::Json)?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek().ok_or(Error::Json)?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: a low surrogate escape must follow.
                                self.expect(b"\\u")?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Error::Json);
                                }
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(Error::Json);
                            }
                            let ch = char::from_u32(cp).ok_or(Error::Json)?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(Error::Json),
                    }
                }
                0x00..=0x1f => return Err(Error::Json),
                _ => out.push(c),
            }
        }
        // The input was `&str`, escapes produce valid UTF-8, and we copied
        // raw bytes only between quote/backslash boundaries which are ASCII,
        // so the buffer is valid UTF-8. `from_utf8` takes the buffer over
        // without copying it.
        String::from_utf8(core::mem::take(&mut *out)).map_err(|_| Error::Json)
    }

    /// The number of raw bytes from `pos` up to the closing quote of the
    /// string being parsed (the whole remainder when it is unterminated,
    /// which [`string`](Self::string) then rejects).
    fn raw_string_len(&self) -> usize {
        let rest = &self.s[self.pos..];
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                b'"' => return i,
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
        rest.len()
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Number, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Error::Json),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(Error::Json);
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(Error::Json);
            }
        }
        let text = core::str::from_utf8(&self.s[start..self.pos]).map_err(|_| Error::Json)?;
        Ok(Number(String::from(text)))
    }
}

/// A sink that only counts the bytes written to it.
struct Counter(usize);

impl Write for Counter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

/// Runs `write` twice: into a [`Counter`], then into a string of exactly
/// that capacity. A string grown by pushes would leave partial copies of
/// the text, which may hold private key members, in freed buffers.
fn serialize(write: impl Fn(&mut dyn Write) -> fmt::Result) -> String {
    // Neither sink ever reports an error.
    let mut len = Counter(0);
    let _ = write(&mut len);
    let mut out = String::with_capacity(len.0);
    let _ = write(&mut out);
    out
}

fn write_string(s: &str, out: &mut dyn Write) -> fmt::Result {
    out.write_char('"')?;
    // Everything that needs an escape is a single ASCII byte, so the text
    // between two of them is copied as is.
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        out.write_str(&s[start..i])?;
        start = i + 1;
        match b {
            b'"' => out.write_str("\\\"")?,
            b'\\' => out.write_str("\\\\")?,
            b'\n' => out.write_str("\\n")?,
            b'\r' => out.write_str("\\r")?,
            b'\t' => out.write_str("\\t")?,
            0x08 => out.write_str("\\b")?,
            0x0c => out.write_str("\\f")?,
            _ => write!(out, "\\u{b:04x}")?,
        }
    }
    out.write_str(&s[start..])?;
    out.write_char('"')
}

fn write_object(obj: &Object, out: &mut dyn Write) -> fmt::Result {
    out.write_char('{')?;
    for (i, (k, v)) in obj.0.iter().enumerate() {
        if i > 0 {
            out.write_char(',')?;
        }
        write_string(k, out)?;
        out.write_char(':')?;
        write_value(v, out)?;
    }
    out.write_char('}')
}

fn write_value(v: &Value, out: &mut dyn Write) -> fmt::Result {
    match v {
        Value::Null => out.write_str("null"),
        Value::Bool(true) => out.write_str("true"),
        Value::Bool(false) => out.write_str("false"),
        Value::Number(n) => out.write_str(&n.0),
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.write_char('[')?;
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.write_char(',')?;
                }
                write_value(v, out)?;
            }
            out.write_char(']')
        }
        Value::Object(o) => write_object(o, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers() {
        let o = parse_object("{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}").unwrap();
        assert_eq!(o.require_str("alg").unwrap(), "HS256");
        assert_eq!(o.require_str("typ").unwrap(), "JWT");
        let o = parse_object("{ \"kid\" : \"hs256-key\", \"alg\" : \"HS256\" }").unwrap();
        assert_eq!(o.len(), 2);
        let o = parse_object(
            "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}",
        )
        .unwrap();
        assert_eq!(
            o.get("exp"),
            Some(&Value::Number(Number::from_u64(1300819380)))
        );
        assert_eq!(
            o.get("http://example.com/is_root"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn strings_and_escapes() {
        let v = parse(r#""a\"b\\c\/d\né😀""#).unwrap();
        assert_eq!(v.as_str().unwrap(), "a\"b\\c/d\né😀");
        assert!(parse(r#""\ud83d""#).is_err(), "lone high surrogate");
        assert!(parse(r#""\ude00""#).is_err(), "lone low surrogate");
        assert!(parse(r#""\ud83dA""#).is_err(), "bad low surrogate");
        assert!(parse("\"a\nb\"").is_err(), "raw control char");
        assert!(parse(r#""\x""#).is_err(), "unknown escape");
        assert!(parse(r#""abc"#).is_err(), "unterminated");
    }

    #[test]
    fn rejects_duplicates_and_garbage() {
        assert!(parse_object(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_object(r#"{"a":1,}"#).is_err());
        assert!(parse_object(r#"{"a":1} x"#).is_err());
        assert!(parse_object("").is_err());
        assert!(parse_object("[]").is_err());
        assert!(parse("[1,]").is_err());
        assert!(parse("01").is_err());
        assert!(parse("1.").is_err());
        assert!(parse("1e").is_err());
        assert!(parse("-").is_err());
        assert!(parse("tru").is_err());
        assert!(parse("\u{feff}{}").is_err(), "BOM");
        assert!(parse("{\"a\":\u{a0}1}").is_err(), "non-JSON whitespace");
        assert_eq!(
            parse("-1.5e+3").unwrap(),
            Value::Number(Number(String::from("-1.5e+3")))
        );
    }

    #[test]
    fn depth_limit() {
        let deep: String = core::iter::repeat_n('[', MAX_DEPTH + 1)
            .chain(core::iter::repeat_n(']', MAX_DEPTH + 1))
            .collect();
        assert!(parse(&deep).is_err());
        let ok: String = core::iter::repeat_n('[', MAX_DEPTH)
            .chain(core::iter::repeat_n(']', MAX_DEPTH))
            .collect();
        assert!(parse(&ok).is_ok());
    }

    /// A flat object of `n` members `"k0":0, "k1":1, …`, with member
    /// `dup` (if any) renamed to repeat `"k0"`.
    fn flat_object(n: usize, dup: Option<usize>) -> String {
        let mut text = String::from("{");
        for i in 0..n {
            if i > 0 {
                text.push(',');
            }
            let k = if Some(i) == dup { 0 } else { i };
            text.push_str(&alloc::format!(r#""k{k}":{i}"#));
        }
        text.push('}');
        text
    }

    #[test]
    fn member_limit_and_large_objects() {
        // The largest accepted object parses (in `n log n`), keeps its
        // order, and a duplicate anywhere in it is still caught.
        let o = parse_object(&flat_object(MAX_MEMBERS, None)).unwrap();
        assert_eq!(o.len(), MAX_MEMBERS);
        assert_eq!(o.iter().nth(17).map(|(k, _)| k), Some("k17"));
        assert_eq!(
            parse_object(&flat_object(MAX_MEMBERS, Some(MAX_MEMBERS - 1))).unwrap_err(),
            Error::Json
        );
        // One member more is refused, even without a duplicate.
        assert_eq!(
            parse_object(&flat_object(MAX_MEMBERS + 1, None)).unwrap_err(),
            Error::Json
        );
        // The cap is per object, not per document.
        let nested = alloc::format!(
            r#"{{"a":{},"b":{}}}"#,
            flat_object(MAX_MEMBERS, None),
            flat_object(MAX_MEMBERS, None)
        );
        assert!(parse_object(&nested).is_ok());
    }

    #[test]
    fn sort_unique_rejects_duplicates() {
        let mut names = ["b", "a"];
        sort_unique(&mut names).unwrap();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(
            sort_unique(&mut ["a", "b", "a"]).unwrap_err(),
            Error::Malformed
        );
        sort_unique(&mut []).unwrap();
    }

    #[test]
    fn zeroize_wipes_recursively() {
        let mut o = parse_object(r#"{"d":"c2VjcmV0","n":[1,{"k":"AAAA"}],"b":true}"#).unwrap();
        o.zeroize();
        assert!(o.is_empty());
        let mut v = parse(r#"[{"k":"AAAA"},"x",2]"#).unwrap();
        v.zeroize();
        assert_eq!(v, Value::Null);
    }

    #[test]
    fn strings_are_decoded_without_reallocation() {
        // The decode buffer is sized to the raw span (104 bytes here: two
        // escapes decode to one byte each) up front; growing it push by
        // push would have ended at 128.
        let raw = alloc::format!(r#""{}\/\n""#, "x".repeat(100));
        let Value::String(s) = parse(&raw).unwrap() else {
            panic!("string");
        };
        assert_eq!(s.len(), 102);
        assert_eq!(s.capacity(), 104);
        // The pre-scan copes with a dangling escape at the end of input.
        assert!(parse("\"ab\\").is_err());
        assert!(parse("\"ab\\\"").is_err());
    }

    #[test]
    fn serializes_compactly() {
        let mut o = Object::new();
        o.insert_str("alg", "HS256").unwrap();
        o.insert_str("kid", "a\"b\n").unwrap();
        o.insert("n", Value::Number(Number::from_u64(7))).unwrap();
        o.insert(
            "arr",
            Value::Array(alloc::vec![Value::Null, Value::Bool(false)]),
        )
        .unwrap();
        assert!(o.insert_str("alg", "x").is_err());
        let text = o.to_json();
        assert_eq!(
            text,
            r#"{"alg":"HS256","kid":"a\"b\n","n":7,"arr":[null,false]}"#
        );
        assert_eq!(parse_object(&text).unwrap(), o);
    }

    /// The output is measured before it is allocated, escapes included, so
    /// that no reallocation leaves a partial copy of a secret behind.
    #[test]
    fn serializes_without_reallocation() {
        let mut o = Object::new();
        let odd = "é\u{1}\"\\\n\r\t\u{8}\u{c}\u{1f}😀";
        o.insert_str(odd, &odd.repeat(50)).unwrap();
        o.insert_str("d", &"x".repeat(100)).unwrap();
        let text = o.to_json();
        assert_eq!(text.capacity(), text.len());
        assert!(text.starts_with(r#"{"é\u0001\"\\\n\r\t\b\f\u001f😀":"#));
        assert_eq!(parse_object(&text).unwrap(), o);
        let value = Value::Object(o);
        assert_eq!(value.to_json(), text);
        assert_eq!(value.to_json().capacity(), text.len());
    }

    #[test]
    fn number_accessors() {
        assert_eq!(Number(String::from("42")).as_u64(), Some(42));
        assert_eq!(Number(String::from("-1")).as_u64(), None);
        assert_eq!(Number(String::from("1.0")).as_u64(), None);
        assert_eq!(Number(String::from("99999999999999999999")).as_u64(), None);
    }
}
