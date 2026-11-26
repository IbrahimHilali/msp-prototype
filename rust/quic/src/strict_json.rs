//! Strict JSON decoding shared by the MSP and MRP profiles.
//! serde_json already rejects invalid UTF-8, BOMs, NaN/Infinity tokens and
//! lone surrogates; this adds duplicate-key rejection at every depth.

/// JSON value that rejects duplicate object keys at any depth, so a payload can
/// never be read differently by two parsers (last-wins vs first-wins).
pub struct UniqueKeys(pub serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("JSON") }
            fn visit_bool<E>(self, v: bool) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_i64<E>(self, v: i64) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_u64<E>(self, v: u64) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_f64<E>(self, v: f64) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(serde_json::Number::from_f64(v).map_or(serde_json::Value::Null, Into::into)))
            }
            fn visit_str<E>(self, v: &str) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_string<E>(self, v: String) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_unit<E>(self) -> Result<UniqueKeys, E> { Ok(UniqueKeys(serde_json::Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueKeys, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueKeys(item)) = seq.next_element()? { items.push(item); }
                Ok(UniqueKeys(items.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, UniqueKeys(value))) = map.next_entry::<String, UniqueKeys>()? {
                    if out.insert(key, value).is_some() { return Err(A::Error::custom("duplicate key")); }
                }
                Ok(UniqueKeys(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}

