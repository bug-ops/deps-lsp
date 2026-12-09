//! `serde` helpers for registry fields whose absence of a usable value must not fail the whole
//! response.

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

/// Reads a malformed value, `null` included, as the type's default instead of failing.
///
/// For optional signals such as a deprecation notice, where a missing signal is harmless and
/// a failed version list is not. Pair it with `#[serde(default)]` so an absent field works too.
///
/// # Errors
///
/// Only when the input itself is invalid, never for a value of the wrong shape.
///
/// # Examples
///
/// ```
/// #[derive(serde::Deserialize)]
/// struct Package {
///     #[serde(default, deserialize_with = "deps_core::serde_lenient::or_default")]
///     discontinued: bool,
/// }
///
/// let package: Package = serde_json::from_str(r#"{"discontinued": "yes"}"#).unwrap();
/// assert!(!package.discontinued);
/// ```
pub fn or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Lenient<T> {
        Valid(T),
        Malformed(IgnoredAny),
    }
    Ok(match Lenient::<T>::deserialize(deserializer)? {
        Lenient::Valid(value) => value,
        Lenient::Malformed(_) => T::default(),
    })
}

#[cfg(test)]
mod tests {
    #[derive(Debug, serde::Deserialize)]
    struct Wrapper {
        #[serde(default, deserialize_with = "super::or_default")]
        value: Option<u8>,
    }

    #[test]
    fn null_missing_and_malformed_all_read_as_none() {
        for json in ["{}", r#"{"value": null}"#, r#"{"value": [1]}"#] {
            let parsed: Wrapper = serde_json::from_str(json).unwrap();
            assert_eq!(parsed.value, None, "{json}");
        }
        let parsed: Wrapper = serde_json::from_str(r#"{"value": 7}"#).unwrap();
        assert_eq!(parsed.value, Some(7));
    }
}
