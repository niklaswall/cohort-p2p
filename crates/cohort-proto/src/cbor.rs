//! Deterministic CBOR (spec §11.1, Appendix A.1).
//!
//! Decoding is strict: the input must be exactly the canonical encoding of the
//! decoded value. That rejects non-shortest integers, indefinite lengths, and
//! unsorted or duplicate map keys. Floats and tags are rejected outright.

use crate::error::{Error, Result};
pub use ciborium::value::{Integer, Value};

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("writing to Vec cannot fail");
    out
}

/// Decode `bytes` as one canonical CBOR item.
pub fn decode(bytes: &[u8]) -> Result<Value> {
    let v: Value = ciborium::de::from_reader(bytes).map_err(|e| Error::decode(format!("cbor: {e}")))?;
    check_value(&v)?;
    if encode(&v) != bytes {
        return Err(Error::decode("non-canonical CBOR encoding"));
    }
    Ok(v)
}

fn check_value(v: &Value) -> Result<()> {
    match v {
        Value::Float(_) => Err(Error::decode("floats are not allowed")),
        Value::Tag(..) => Err(Error::decode("CBOR tags are not allowed")),
        Value::Null => Err(Error::decode("null is not allowed")),
        Value::Integer(i) => {
            if i128::from(*i) < 0 {
                Err(Error::decode("negative integers are not allowed"))
            } else {
                Ok(())
            }
        }
        Value::Array(a) => a.iter().try_for_each(check_value),
        Value::Map(m) => {
            let mut prev: Option<Vec<u8>> = None;
            for (k, val) in m {
                check_value(k)?;
                check_value(val)?;
                let kb = encode(k);
                if let Some(p) = &prev {
                    if kb <= *p {
                        return Err(Error::decode("map keys not strictly ascending"));
                    }
                }
                prev = Some(kb);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ------------------------------------------------------------ builders

pub fn u(n: u64) -> Value {
    Value::Integer(Integer::from(n))
}
pub fn b(x: &[u8]) -> Value {
    Value::Bytes(x.to_vec())
}
pub fn t(s: &str) -> Value {
    Value::Text(s.to_string())
}
pub fn arr(v: Vec<Value>) -> Value {
    Value::Array(v)
}
pub fn bytes_arr<T: AsRef<[u8]>>(v: &[T]) -> Value {
    Value::Array(v.iter().map(|x| b(x.as_ref())).collect())
}

/// Builder for struct maps with small uint keys. Keys are sorted on `build`.
#[derive(Default)]
pub struct MapBuilder(Vec<(u64, Value)>);

impl MapBuilder {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    pub fn put(mut self, k: u64, v: Value) -> Self {
        self.0.push((k, v));
        self
    }
    pub fn opt(self, k: u64, v: Option<Value>) -> Self {
        match v {
            Some(v) => self.put(k, v),
            None => self,
        }
    }
    pub fn build(mut self) -> Value {
        self.0.sort_by_key(|(k, _)| *k);
        Value::Map(self.0.into_iter().map(|(k, v)| (u(k), v)).collect())
    }
}

/// Sort an arbitrary map's entries by the bytewise order of their encoded keys.
pub fn sorted_map(mut entries: Vec<(Value, Value)>) -> Value {
    entries.sort_by_cached_key(|(k, _)| encode(k));
    Value::Map(entries)
}

// ------------------------------------------------------------ accessors

pub fn as_u64(v: &Value) -> Result<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| Error::decode("integer out of range")),
        _ => Err(Error::decode("expected integer")),
    }
}
pub fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::decode("expected byte string")),
    }
}
pub fn as_fixed<const N: usize>(v: &Value) -> Result<[u8; N]> {
    as_bytes(v)?
        .try_into()
        .map_err(|_| Error::decode(format!("expected {N}-byte string")))
}
pub fn as_text(v: &Value) -> Result<&str> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(Error::decode("expected text string")),
    }
}
pub fn as_bool(v: &Value) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(Error::decode("expected bool")),
    }
}
pub fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::decode("expected array")),
    }
}

/// View over a struct map with uint keys, enforcing Appendix A.1 rule 2:
/// unknown keys 0–15 are an error, 16–23 are ignored, larger keys are an error.
pub struct MapView<'a> {
    entries: &'a [(Value, Value)],
}

impl<'a> MapView<'a> {
    /// `known` lists the keys defined for this structure.
    pub fn new(v: &'a Value, known: &[u64]) -> Result<Self> {
        let entries = match v {
            Value::Map(m) => m.as_slice(),
            _ => return Err(Error::decode("expected map")),
        };
        for (k, _) in entries {
            let k = as_u64(k)?;
            if k > 23 || (k <= 15 && !known.contains(&k)) {
                return Err(Error::decode(format!("unknown map key {k}")));
            }
        }
        Ok(Self { entries })
    }

    pub fn get(&self, key: u64) -> Option<&'a Value> {
        self.entries
            .iter()
            .find(|(k, _)| matches!(k, Value::Integer(i) if u64::try_from(*i) == Ok(key)))
            .map(|(_, v)| v)
    }
    pub fn req(&self, key: u64) -> Result<&'a Value> {
        self.get(key).ok_or_else(|| Error::decode(format!("missing map key {key}")))
    }
    pub fn u64(&self, key: u64) -> Result<u64> {
        as_u64(self.req(key)?)
    }
    pub fn bytes(&self, key: u64) -> Result<&'a [u8]> {
        as_bytes(self.req(key)?)
    }
    pub fn fixed<const N: usize>(&self, key: u64) -> Result<[u8; N]> {
        as_fixed(self.req(key)?)
    }
    pub fn opt_fixed<const N: usize>(&self, key: u64) -> Result<Option<[u8; N]>> {
        self.get(key).map(as_fixed).transpose()
    }
    pub fn text(&self, key: u64) -> Result<&'a str> {
        as_text(self.req(key)?)
    }
    pub fn opt_text(&self, key: u64) -> Result<Option<String>> {
        self.get(key).map(|v| as_text(v).map(str::to_string)).transpose()
    }
    pub fn bool(&self, key: u64) -> Result<bool> {
        as_bool(self.req(key)?)
    }
    pub fn array(&self, key: u64) -> Result<&'a [Value]> {
        as_array(self.req(key)?)
    }
    pub fn fixed_list<const N: usize>(&self, key: u64) -> Result<Vec<[u8; N]>> {
        self.array(key)?.iter().map(as_fixed).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_strictness() {
        let v = MapBuilder::new().put(2, u(5)).put(0, b(&[1, 2])).build();
        let e = encode(&v);
        assert_eq!(decode(&e).unwrap(), v);
        // non-shortest integer: 0x18 0x05 instead of 0x05
        assert!(decode(&[0x18, 0x05]).is_err());
        // unsorted map {2:0, 0:0}
        assert!(decode(&[0xa2, 0x02, 0x00, 0x00, 0x00]).is_err());
        // duplicate key {0:0, 0:0}
        assert!(decode(&[0xa2, 0x00, 0x00, 0x00, 0x00]).is_err());
        // indefinite-length byte string
        assert!(decode(&[0x5f, 0x41, 0x00, 0xff]).is_err());
        // float
        assert!(decode(&[0xf9, 0x3c, 0x00]).is_err());
        // trailing bytes
        assert!(decode(&[0x00, 0x00]).is_err());
    }

    #[test]
    fn map_view_key_rules() {
        let v = MapBuilder::new().put(0, u(1)).put(17, u(1)).build();
        assert!(MapView::new(&v, &[0]).is_ok()); // 17 is an ignorable extension
        let v = MapBuilder::new().put(0, u(1)).put(5, u(1)).build();
        assert!(MapView::new(&v, &[0]).is_err()); // 5 is unknown and reserved
    }
}
