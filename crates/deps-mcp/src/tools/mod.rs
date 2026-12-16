//! One module per tool: its input, output and logic.

pub(crate) mod advisory;
pub(crate) mod check;
pub(crate) mod resolve;
pub(crate) mod suggest;
#[cfg(all(test, feature = "test-util", feature = "cargo"))]
mod tests;

use deps_core::EcosystemId;
use rmcp::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer};

use crate::failure::{Failure, FailureKind};

// ASSUMPTION: the Deno identity of a JSR package is `@scope/name`; the manifest's `jsr:`
// scheme is added on input and removed from dependency names. `npm:` names keep theirs.
const JSR_SCHEME: &str = "jsr:";

/// The manifest spelling of a package identity given by a client.
pub(crate) fn manifest_name(ecosystem: EcosystemId, identity: String) -> String {
    match ecosystem {
        EcosystemId::Deno if !identity.contains(':') => format!("{JSR_SCHEME}{identity}"),
        _ => identity,
    }
}

/// The package identity of a manifest dependency name.
pub(crate) fn identity_name(ecosystem: EcosystemId, name: &str) -> &str {
    match ecosystem {
        EcosystemId::Deno => name.strip_prefix(JSR_SCHEME).unwrap_or(name),
        _ => name,
    }
}

/// Longest package name, requirement or advisory id accepted, in bytes.
const MAX_ARGUMENT_BYTES: usize = 4096;

/// Rejects an argument too long to be a name, before it is parsed or sent anywhere.
pub(crate) fn bounded(argument: &str) -> Result<(), Failure> {
    if argument.len() > MAX_ARGUMENT_BYTES {
        return Err(Failure::invalid_input(format!(
            "arguments are limited to {MAX_ARGUMENT_BYTES} bytes"
        )));
    }
    Ok(())
}

/// An ecosystem named by a client. An unknown name still deserializes, so it is reported as a
/// tool failure with a kind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EcosystemParam(Option<EcosystemId>);

impl EcosystemParam {
    pub(crate) fn id(self) -> Result<EcosystemId, Failure> {
        self.0.ok_or_else(unknown_ecosystem)
    }
}

pub(crate) fn unknown_ecosystem() -> Failure {
    Failure::new(
        FailureKind::UnknownEcosystem,
        "unknown ecosystem, or not compiled into this server",
    )
}

impl<'de> Deserialize<'de> for EcosystemParam {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|name| Self(name.parse().ok()))
    }
}

impl JsonSchema for EcosystemParam {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Ecosystem".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let ids: Vec<&str> = EcosystemId::ALL.iter().map(|id| id.id()).collect();
        json_schema!({"type": "string", "enum": ids})
    }
}
