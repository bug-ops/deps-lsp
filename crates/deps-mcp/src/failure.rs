//! The closed set of tool failures.

use rmcp::ErrorData;
use rmcp::handler::server::common::FromContextPart;
use rmcp::handler::server::tool::{IntoCallToolResult, ToolCallContext};
use rmcp::model::{CallToolResponse, CallToolResult};
use rmcp::schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Why a tool call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum FailureKind {
    InvalidInput,
    OutsideWorkspace,
    NotFound,
    SymlinkRefused,
    NotAFile,
    NotAManifest,
    EcosystemMismatch,
    TooLarge,
    ReadFailed,
    ParseFailed,
    UnknownEcosystem,
    InvalidPackageName,
    PackageNotFound,
    /// The name is routed to a private or undeterminable source.
    PrivateSource,
    NotDeclared,
    RegistryUnavailable,
    LatestCheckFailed,
    AdvisoryNotFound,
    AdvisoryUnavailable,
    VersionNotFound,
    VersionAmbiguous,
    VersionUnselectable,
    DocsUnavailable,
    Timeout,
}

/// A failed tool call: an `isError` result carrying `{kind, message}`. Messages name no
/// absolute path.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Failure {
    pub(crate) kind: FailureKind,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(FailureKind::InvalidInput, message)
    }
}

impl IntoCallToolResult for Failure {
    fn into_call_tool_result(self) -> Result<CallToolResponse, ErrorData> {
        let value = serde_json::to_value(&self).unwrap_or_else(|error| {
            tracing::error!(%error, "failed to serialize a tool failure");
            serde_json::Value::Null
        });
        Ok(CallToolResult::structured_error(value).into())
    }
}

/// Tool arguments, where a mismatch with the input schema is a [`Failure`] like any other.
///
/// Named like `rmcp`'s own extractor because the `tool` macro derives `inputSchema` from a
/// parameter type with that name.
pub(crate) struct Parameters<T>(pub(crate) Result<T, Failure>);

impl<T: JsonSchema> JsonSchema for Parameters<T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        T::schema_name()
    }

    fn json_schema(generator: &mut rmcp::schemars::SchemaGenerator) -> rmcp::schemars::Schema {
        T::json_schema(generator)
    }
}

impl<S, T: DeserializeOwned> FromContextPart<ToolCallContext<'_, S>> for Parameters<T> {
    fn from_context_part(context: &mut ToolCallContext<'_, S>) -> Result<Self, ErrorData> {
        let arguments = context.arguments.take().unwrap_or_default();
        // The deserializer's message would echo what the client sent.
        Ok(Self(
            serde_json::from_value(serde_json::Value::Object(arguments))
                .map_err(|_| Failure::invalid_input("arguments do not match the input schema")),
        ))
    }
}
