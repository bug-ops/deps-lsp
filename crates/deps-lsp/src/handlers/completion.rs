//! Completion handler implementation.
//!
//! Delegates to ecosystem-specific completion logic.

use crate::config::DepsConfig;
use crate::document::{
    DocumentUnavailable, PendingChange, ServerState, load_document, tracked_ecosystem,
};
use deps_core::EcosystemId;
use deps_core::completion::{
    COMPLETION_SEARCH_TIMEOUT, CompletionOrigin, is_valid_completion_prefix_len,
};
use deps_core::policy_config::{CheckState, OsvChecks};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{
    CompletionItem, CompletionItemTag, CompletionList, CompletionParams, CompletionResponse,
    Position, Uri,
};

// Keystroke-driven, so completion gets its own short timeout instead of sharing the 30s
// HTTP client timeout used elsewhere ([`COMPLETION_SEARCH_TIMEOUT`]).
//
// Shared with `deps_core::completion`, not kept local: registry paths that retry
// internally on failure (e.g. deps-maven's search, #274) size their retry budget against
// this same value.

/// How long completion waits for a received change to be committed before withholding its items.
const PENDING_CHANGE_WAIT: Duration = Duration::from_millis(200);

/// A response with no items that makes the client ask again on the next keystroke.
fn withheld_response() -> CompletionResponse {
    CompletionResponse::List(CompletionList {
        is_incomplete: true,
        items: vec![],
    })
}

/// Handles completion requests.
///
/// Delegates to the appropriate ecosystem implementation based on the document type.
/// Falls back to text-based completion when TOML parsing fails (user is still typing).
///
/// Returns an empty incomplete list when a received change does not commit in time, or the text
/// is superseded during generation, so no edit range ever refers to an outdated text.
#[tracing::instrument(
    skip(state, params, client, config),
    fields(uri = ?params.text_document_position.text_document.uri, ecosystem = tracing::field::Empty)
)]
pub async fn handle_completion(
    state: Arc<ServerState>,
    params: CompletionParams,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Option<CompletionResponse> {
    let uri = &params.text_document_position.text_document.uri;
    let position = params.text_document_position.position;

    tracing::info!(
        "completion request: uri={:?}, line={}, character={}",
        uri,
        position.line,
        position.character
    );

    // Acquires the config RwLock before the DashMap shard guard, never the reverse
    // (matches hover.rs/diagnostics.rs). `osv_checks` feeds the OSV
    // latest-verdict gate below (issue #1517 critique S1/S3) — the same gate every other
    // renderer reads before deciding whether `latest_status` applies at all.
    let (freshness, osv_checks) = {
        let config = config.read().await;
        (
            config.policy.freshness.to_freshness(),
            config.policy.osv_checks(),
        )
    };

    // Resolved without I/O before the load/lookup early returns below (a claimed catalog is
    // routed once tracked). `is_some_and`, not `?`, so an unrecognized URI falls through to
    // `false` instead of short-circuiting.
    let package_search_is_incomplete = crate::lsp_types_interop::from_lsp_uri(uri)
        .and_then(|domain_uri| tracked_ecosystem(&state, uri, &domain_uri))
        .is_some_and(|e| e.package_search_is_incomplete());

    // Shared by the early returns below so both report `isIncomplete` consistently when
    // `fallback_completion`'s package-name search may be truncated (#419 S1) — `None`
    // would serialize as LSP `null`, giving the client nothing to invalidate.
    let context_less_response = || package_search_is_incomplete.then(withheld_response);

    // Latency-critical: the cold-start load is capped at 200ms.
    if state.get_document(uri).is_none() {
        tracing::info!("completion: document not loaded, loading from disk");

        let load_result = tokio::time::timeout(
            Duration::from_millis(200),
            load_document(uri, Arc::clone(&state), client.clone(), Arc::clone(&config)),
        )
        .await;

        match load_result {
            Ok(Ok(())) => {
                tracing::debug!("completion: document loaded successfully");
            }
            Ok(Err(DocumentUnavailable::Unsupported | DocumentUnavailable::ColdStartDisabled)) => {
                tracing::debug!("completion: document not loadable here");
                return context_less_response();
            }
            Ok(Err(DocumentUnavailable::LoadInFlight)) => {
                tracing::debug!(
                    "completion: an open or cold start is in flight, withholding items"
                );
                return Some(withheld_response());
            }
            Ok(Err(DocumentUnavailable::NotLoaded)) => {
                tracing::warn!("completion: document load failed");
                return context_less_response();
            }
            Err(_) => {
                tracing::warn!("completion: document load timed out");
                return context_less_response();
            }
        }
    }

    if state.settle_pending_change(uri, PENDING_CHANGE_WAIT).await == PendingChange::TimedOut {
        tracing::debug!("completion: a received change is not committed, withholding items");
        return Some(withheld_response());
    }

    // A single shard acquisition, not two separate ones for `content` and `parse_result`:
    // a concurrent `didChange` between them could pair a `parse_result` with `content` from
    // a different revision, and `generate_completions` correlates the two (#319 review).
    // `with_document` makes releasing the guard structural, not a convention (#333).
    let Some((ecosystem_id, content, manifest, revision)) = state.with_document(uri, |doc| {
        (
            doc.ecosystem,
            doc.content.clone(),
            doc.manifest_arc(),
            doc.revision(),
        )
    }) else {
        tracing::warn!("completion: document not found: {:?}", uri);
        return context_less_response();
    };

    tracing::Span::current().record("ecosystem", ecosystem_id.id());

    tracing::info!(
        "completion: ecosystem={}, has_parse_result={}",
        ecosystem_id,
        manifest.is_some()
    );

    // Try parse_result first, fall back to text-based detection. `is_incomplete` (#427) is
    // OR'd with `package_search_is_incomplete()` whenever `fallback_completion` actually
    // runs: it always does a raw package-name search regardless of the primary context, so
    // it only coincidentally inherits the primary's completeness signal.
    // Impl-critic S4 (#1524): threaded through to `apply_osv_latest_verdict_to_completions`
    // below alongside `items`/`is_incomplete` — the fallback (raw-text package-name search)
    // path is always a package-name search regardless of which branch reached it, never
    // `Version`, so it's hardcoded to `PackageName` rather than inheriting whatever origin the
    // ecosystem itself returned (which could be `Version` on the "ecosystem returned empty,
    // trying fallback" branch).
    let (mut items, is_incomplete, origin) = if let Some(manifest) = manifest {
        match state.ecosystem_registry.get(ecosystem_id) {
            Some(ecosystem) => {
                // The DashMap shard `Ref` was already dropped above: holding it across
                // this `COMPLETION_SEARCH_TIMEOUT`-bounded await would block a concurrent
                // `documents.get_mut` on the same shard for the duration (#319).
                let completion_result = tokio::time::timeout(
                    COMPLETION_SEARCH_TIMEOUT,
                    manifest.generate_completions(position, &content, freshness),
                )
                .await;

                match completion_result {
                    // Try fallback: handles the case where the user is typing a new package name.
                    // `CompletionOrigin::allows_package_name_fallback` (#1184 Gap 2, #1195) gates
                    // this: an ecosystem's `origin` blocks it when the cursor was positively
                    // resolved to a non-package-name context (e.g. `Version`) and the item was
                    // withheld deliberately, not because context detection came up empty.
                    Ok(completions)
                        if completions.items.is_empty()
                            && completions.origin.allows_package_name_fallback() =>
                    {
                        tracing::info!("completion: ecosystem returned empty, trying fallback");
                        let fallback_items =
                            fallback_completion(&state, ecosystem_id, position, &content).await;
                        (
                            fallback_items,
                            completions.is_incomplete || ecosystem.package_search_is_incomplete(),
                            CompletionOrigin::PackageName,
                        )
                    }
                    Ok(completions) => (
                        completions.items,
                        completions.is_incomplete,
                        completions.origin,
                    ),
                    // Timed out, not genuinely empty: a fallback search against the same
                    // slow registry would likely time out too, doubling the worst case.
                    Err(_) => {
                        tracing::warn!(
                            "completion: generate_completions timed out after \
                             {}s, skipping fallback search",
                            COMPLETION_SEARCH_TIMEOUT.as_secs()
                        );
                        (vec![], false, CompletionOrigin::Unresolved)
                    }
                }
            }
            None => {
                tracing::warn!("completion: ecosystem not found for id: {ecosystem_id}");
                (vec![], false, CompletionOrigin::Unresolved)
            }
        }
    } else {
        // No `parse_result`: `generate_completions` was never called, so
        // `package_search_is_incomplete` (resolved above) is the only signal available —
        // matches the mid-typing, parse-failed state (`new_without_parse_result`).
        (
            fallback_completion(&state, ecosystem_id, position, &content).await,
            package_search_is_incomplete,
            CompletionOrigin::PackageName,
        )
    };

    // Issue #1517/#1524: the sealed `Ecosystem::generate_completions` has no `VersionData` in
    // scope (spec 072 N6b), so the OSV verdict gate every other renderer applies runs here as
    // a post-process step instead — demoting/flagging every item that is not
    // `Verified`/`NotApplicable`, not only whichever one is displayed as "latest".
    apply_osv_latest_verdict_to_completions(&state, uri, position, osv_checks, origin, &mut items);

    if !state.is_revision_current(uri, revision) {
        tracing::debug!("completion: document superseded during generation, withholding items");
        return Some(withheld_response());
    }

    tracing::info!("completion: returning {} items", items.len());

    if is_incomplete {
        // Must still be a `List` even when `items` is empty: `None` serializes as LSP
        // `null`, giving the client nothing to invalidate (#419 C1).
        Some(CompletionResponse::List(CompletionList {
            is_incomplete: true,
            items,
        }))
    } else if items.is_empty() {
        None
    } else {
        Some(CompletionResponse::Array(items))
    }
}

/// Whether `candidate` is the declaration `target` names: same package at the same source
/// ranges.
///
/// The two come from independently produced views of one document, so storage identity cannot
/// be relied on; ranges identify a declaration within a document.
fn same_declaration(
    candidate: &dyn deps_core::Dependency,
    target: &dyn deps_core::Dependency,
) -> bool {
    candidate.name() == target.name()
        && candidate.name_range() == target.name_range()
        && candidate.version_range() == target.version_range()
}

/// Demotes/flags every entry in `items` unless its own [`LatestVerdict`] is `Verified` or
/// `NotApplicable` — the completion-specific counterpart of every other renderer's identical
/// gate (issue #1517 for the item displayed as "latest"; issue #1524 for every other item).
///
/// [`LatestVerdict`]: deps_core::lsp_helpers::LatestVerdict
///
/// Runs as a post-process step rather than inside `Ecosystem::generate_completions` itself:
/// that trait method is sealed and has no `VersionData` in scope to consult (spec 072 N6b), so
/// there is no way for an ecosystem's own implementation to reach `DocumentState::signals`.
///
/// Critique S1 fixed two fail-open gaps in an earlier version of this function that only ever
/// covered the one item displayed as "latest": it returned early (leaving that item's
/// `preselect: true` untouched) whenever there was no `latest_status` map entry at all —
/// including the entire pre-phase-B window, before OSV has ever checked this document once —
/// and it only ever demoted an item whose version matched a *stale* map entry's own recorded
/// version, so a freshly re-fetched "latest" that had since diverged from that stale entry
/// passed through unexamined. Calling `latest_verdict`/`candidate_verdict` directly (the same
/// functions every other renderer calls) closes both: an absent/stale entry resolves to
/// [`deps_core::lsp_helpers::LatestVerdict::Unverified`] (fail closed), not "untouched".
///
/// `osv_checks` (`policy.osv_checks()`,
/// resolved by the caller) selects whether `Some(&doc.signals.latest_status)`/`Some(&doc.signals.
/// candidate_status)` or `None` is passed to `latest_verdict`/`candidate_verdict` — mirrors
/// `SignalsSnapshotBuilder::with_latest_status`'s same gate (issue #1517 design point 7):
/// `None` means OSV checking does not apply to this scan at all (`NotApplicable`), while
/// `Some(&empty map)` means checking is on but phase B has not committed a result for this
/// dependency yet (`Unverified`, fail closed).
///
/// The gate for whether to run at all is `origin == CompletionOrigin::Version` (impl-critic
/// S4): the typed signal `Ecosystem::generate_completions` already resolved and returned,
/// mirroring `CompletionOrigin::allows_package_name_fallback`'s own precedent for trusting this
/// field over a positional/shape heuristic. Positional heuristics don't transfer across
/// ecosystems here: `EcosystemFormatter::is_position_on_dependency`'s default only checks
/// `version_range`, but PyPI's and Composer's overrides widen that span to include the
/// package-name position too (PyPI extras completion, Composer's alias forms), so using it as
/// the *sole* gate would also reach package-name completion items on those two ecosystems and
/// demote every one of them as `Unverified` on every keystroke.
///
/// A single, synchronous [`ServerState::with_document`] snapshot (no guard crosses an await —
/// issue #319) locates the dependency at `position` via
/// [`deps_core::completion::version_dependency_at_position`] (impl-critic S5) — the same
/// two-pass lookup an ecosystem's own version-completion dispatch applies (pass 1 by
/// `version_range`; pass 2 a same-line fallback using `name_range` when `version_range` is
/// absent, e.g. Maven's self-closing `<version/>` tag), not `is_position_on_dependency`, whose
/// default misses exactly that case. A lookup miss past this point — `origin == Version`
/// already confirmed this is genuinely a version context, so one shouldn't happen, but the
/// document/ecosystem/parse_result can still have disappeared between the request and this
/// post-process step — fails *closed*: every item is marked
/// [`deps_core::lsp_helpers::LatestVerdict::Unverified`] rather than left untouched (see the
/// body's `unwrap_or_else`).
fn apply_osv_latest_verdict_to_completions(
    state: &ServerState,
    uri: &Uri,
    position: Position,
    osv_checks: OsvChecks,
    origin: CompletionOrigin,
    items: &mut [CompletionItem],
) {
    use deps_core::lsp_helpers::LatestVerdict;

    // Impl-critic S4 (#1524): `origin != Version` covers every non-version completion,
    // including the fallback (raw-text package-name search) path, which `handle_completion`
    // always reports as `PackageName` regardless of which branch reached it.
    //
    // Impl-critic N3: `!vulnerabilities_enabled` must also return here, before the fail-closed
    // fallback further down — OSV checking not applying to this scan at all is `NotApplicable`
    // (untouched), never `Unverified`. Checking it this early, alongside `origin`, means a
    // later lookup miss can safely fail closed unconditionally, without needing to re-check
    // this flag at that point too.
    if items.is_empty() || origin != CompletionOrigin::Version || !osv_checks.is_active() {
        return;
    }

    // Impl-critic M1 (#1524): which item (if any) is "the latest" is only a per-item *routing*
    // signal now (`latest_verdict` vs `candidate_verdict` below), never the gate that decides
    // whether to run at all. Gating on `items`' own shape instead (the pre-#1524 code's
    // approach) meant a dropped/adversarial "latest" item — e.g. `select_latest_matching`
    // returning `None`, or an unsafe registry string filtered out by `is_safe_version_string` —
    // left every *other* item ungated too, the same fail-open bug class #1524 itself fixes for
    // code actions.
    //
    // Issue #1534: keyed on `label` (with any "(latest)" suffix stripped), never
    // `insert_text`. `build_version_completion` (deps-core) sets `label` to the real
    // registry version string unconditionally, but `complete_versions_generic_replacing`
    // may afterwards rewrite `insert_text` through `PackageRendering::
    // format_version_for_completion` to match the *typed* presentation style (e.g.
    // Composer's `v`-prefix preservation, #1435 S3) — a value that no longer matches the
    // bare registry version OSV's phase B actually keyed its check against, so every
    // Composer item failed this lookup and rendered as unconditionally `Unverified`.
    // `label` is never touched by that styling step (see that function's own doc), so it
    // stays the correct key for every ecosystem, including the common case where
    // `insert_text` already equals the bare version.
    let versions: Vec<String> = items
        .iter()
        .map(|item| {
            item.label
                .strip_suffix(" (latest)")
                .unwrap_or(&item.label)
                .to_string()
        })
        .collect();
    let latest_idx = items
        .iter()
        .position(|item| item.preselect == Some(true) || item.label.ends_with(" (latest)"));

    let verdicts: Option<Vec<LatestVerdict>> = state
        .with_document(uri, |doc| {
            let manifest = doc.manifest()?;
            // Impl-critic S5 (#1524): the same two-pass lookup
            // `literal_version_dependency_in_scope` applies before its own literal-value check
            // — pass 1 by `version_range`, pass 2 a same-line fallback using `name_range` when
            // `version_range` is absent entirely — not `is_position_on_dependency`, whose
            // default only checks `version_range` and live-verified misses Maven's
            // self-closing `<version/>` tag (no version *text* to have a `version_range` over),
            // even though the ecosystem's own completion dispatch found the dependency fine via
            // this same lookup to produce the very items being gated here.
            let dep = deps_core::completion::version_dependency_at_position(
                manifest,
                position,
                deps_core::completion::DeclarationScope::Unchecked,
            )?;
            let vuln_keys = manifest.vulnerability_keys(
                &doc.signals.resolved_versions,
                Some(&doc.signals.resolved_version_candidates),
            );
            let (latest_status, candidate_status) = match osv_checks.state() {
                CheckState::Active => (
                    Some(&doc.signals.latest_status),
                    Some(&doc.signals.candidate_status),
                ),
                CheckState::Inactive => (None, None),
            };

            // The item identified as "latest" is checked against `latest_status` (#1517, phase
            // B's single "latest" check); every other item against `candidate_status` (#1524,
            // phase B's separate multi-candidate check) — the two are deliberately different maps
            // (see each field's own doc), so an item must be routed to the one that actually
            // covers it, not merged into a single lookup.
            let mut verdicts = None;
            manifest.for_each_formatted_dependency(&mut |bound| {
                if verdicts.is_some() || !same_declaration(bound.dependency(), dep) {
                    return;
                }
                let key = deps_core::PackageKey::new(dep.name(), bound.formatter());
                verdicts = Some(
                    versions
                        .iter()
                        .enumerate()
                        .map(|(idx, version)| {
                            if Some(idx) == latest_idx {
                                bound.latest_verdict(latest_status, Some(&vuln_keys), &key, version)
                            } else {
                                bound.candidate_verdict(
                                    candidate_status,
                                    Some(&vuln_keys),
                                    &key,
                                    version,
                                )
                            }
                        })
                        .collect::<Vec<LatestVerdict>>(),
                );
            });
            if verdicts.is_none() {
                tracing::warn!(
                    dependency = dep.name().as_str(),
                    "completion: no formatted dependency matches the dependency at the cursor; \
                     failing closed"
                );
            }
            verdicts
        })
        .flatten();

    // Impl-critic S5 (#1524): `origin == Version` (checked above) already confirmed this is
    // genuinely a version-completion context, so a lookup miss past that point — the document
    // closed between the request and this post-process step, the ecosystem/parse_result
    // disappeared, or (should no longer happen after the S5 fix above, but kept as a fail-safe)
    // `version_dependency_at_position` itself finds nothing — must fail CLOSED: every item
    // unverified, never silently left ungated the way returning early here would.
    let verdicts = verdicts.unwrap_or_else(|| vec![LatestVerdict::Unverified; items.len()]);

    for (item, verdict) in items.iter_mut().zip(verdicts) {
        let (detail_suffix, tag) = match verdict {
            LatestVerdict::Verified | LatestVerdict::NotApplicable => continue,
            LatestVerdict::Flagged { advisory_ids, .. } => (
                if advisory_ids.is_empty() {
                    " (flagged by OSV)".to_string()
                } else {
                    format!(
                        " (flagged by OSV: {})",
                        deps_core::osv::OsvId::join(&advisory_ids, ", ")
                    )
                },
                Some(CompletionItemTag::DEPRECATED),
            ),
            // Impl-critic S2 (#1524): no `DEPRECATED` strikethrough for merely `Unverified` —
            // `complete_versions_generic_replacing`'s prefix filtering means a completion for
            // an older-line prefix (e.g. `serde = "0.9.`) can show *only* versions outside the
            // bounded candidate-check rounds, so every one of them would render as if
            // permanently broken rather than "not yet independently checked". The demotion
            // (sort order, explanatory `detail` text) still applies; only the strikethrough,
            // which reads as an active-defect signal, is withheld.
            LatestVerdict::Unverified => (" (not yet verified against OSV)".to_string(), None),
        };

        item.preselect = Some(false);
        if let Some(tag) = tag {
            item.tags = Some(vec![tag]);
        }
        // Demoted with a `~` prefix (sorts after every plain-digit `sortText` this crate
        // generates elsewhere — `build_completion_sort_text`/version-index-based schemes never
        // emit one) rather than a fixed replacement, so relative ordering among every other
        // (non-flagged) item is preserved.
        item.sort_text = Some(format!("~{}", item.sort_text.clone().unwrap_or_default()));
        item.detail = Some(match item.detail.take() {
            Some(existing) => format!("{existing}{detail_suffix}"),
            None => detail_suffix.trim_start().to_string(),
        });
    }
}

/// Fallback completion when document parsing fails.
///
/// Delegates the raw-text section/prefix detection entirely to the resolved
/// ecosystem's [`deps_core::EcosystemBase::fallback_completion_prefix`] (issue #722) — the
/// per-ecosystem section-boundary and manifest-syntax-stripping heuristics that used to
/// live here now live with each ecosystem crate. This function only owns the two
/// ecosystem-agnostic pieces: resolving the ecosystem, and the length (2-200 chars,
/// [`is_valid_completion_prefix_len`])/no-`=` guard on whatever prefix comes back.
///
/// The ecosystem lookup now happens *before* the section/prefix check (previously
/// after) — same return value either way (empty vec), only log ordering changes.
async fn fallback_completion(
    state: &ServerState,
    ecosystem_kind: EcosystemId,
    position: tower_lsp_server::ls_types::Position,
    content: &str,
) -> Vec<CompletionItem> {
    tracing::info!(
        "fallback_completion: starting for ecosystem={}",
        ecosystem_kind
    );

    let Some(ecosystem) = state.ecosystem_registry.get(ecosystem_kind) else {
        tracing::warn!(
            "fallback_completion: ecosystem not found for id: {}",
            ecosystem_kind
        );
        return vec![];
    };

    let Some(prefix) = ecosystem.fallback_completion_prefix(content, position.into()) else {
        tracing::info!("fallback_completion: no completable prefix at this position");
        return vec![];
    };

    // Same 2-200 char guard every primary completion path uses: an unbounded prefix here
    // would flow into the tracing logs below and into `registry.search`'s request/cache key (#739).
    if prefix.contains('=') || !is_valid_completion_prefix_len(prefix) {
        tracing::info!("fallback_completion: prefix rejected (contains =, or invalid length)");
        return vec![];
    }

    // #1206 S3: must run before this function's own `tracing::info!` below, not just inside `search_packages`.
    if let Some(rejected) =
        deps_core::completion::reject_credential_bearing_value(prefix, "fallback_completion prefix")
    {
        return rejected;
    }

    // Whether the cursor sits inside already-open manifest markup (an XML tag/attribute)
    // that can only safely hold bare candidate text — inserting the full snippet would
    // nest a duplicate copy of the markup already open around the cursor (#724/#728).
    let bare = ecosystem.fallback_completion_is_bare(content, position.into());

    tracing::info!(
        "fallback_completion: prefix = {:?}, bare = {}",
        deps_core::lsp_helpers::truncate_for_diagnostic(prefix, 64),
        bare
    );

    search_packages(ecosystem.as_ref(), prefix, bare).await
}

/// Searches for packages and returns completion items.
///
/// Bounded by [`deps_core::completion::COMPLETION_SEARCH_TIMEOUT`] as a direct, in-place timeout (not a
/// detached `tokio::spawn`): this keeps the search cancellable by the LSP server's own
/// `$/cancelRequest` handling, which wraps the whole request future and aborts it on
/// cancellation — a detached task would sit outside that abort and keep the request's
/// registry connection open regardless.
async fn search_packages(
    ecosystem: &dyn deps_core::Ecosystem,
    query: &str,
    bare: bool,
) -> Vec<CompletionItem> {
    // #1206: defense-in-depth gate, independent of `fallback_completion`'s own (#1206 S3).
    if let Some(rejected) =
        deps_core::completion::reject_credential_bearing_value(query, "search_packages query")
    {
        return rejected;
    }

    tracing::info!(
        "search_packages: query={:?}, ecosystem={}",
        deps_core::lsp_helpers::truncate_for_diagnostic(query, 64),
        ecosystem.id()
    );

    let registry = ecosystem.registry();
    let results =
        match tokio::time::timeout(COMPLETION_SEARCH_TIMEOUT, registry.search(query, 50)).await {
            Ok(Ok(r)) => {
                tracing::info!("search_packages: found {} results", r.len());
                r
            }
            Ok(Err(e)) => {
                tracing::warn!("search_packages: search failed: {}", e);
                return vec![];
            }
            Err(_) => {
                tracing::warn!(
                    "search_packages: timed out after {}s",
                    COMPLETION_SEARCH_TIMEOUT.as_secs()
                );
                return vec![];
            }
        };

    let mut items: Vec<CompletionItem> = results
        .iter()
        .enumerate()
        .filter_map(|(index, metadata)| {
            create_package_completion_item(metadata.as_ref(), ecosystem, bare, index, query)
        })
        .collect();
    deps_core::completion::apply_raw_prefix_filter_text(&mut items, registry.as_ref(), query);
    items
}

/// Creates a completion item for a package.
///
/// Delegates the shared fields (`label`, `kind`, `detail`, `documentation`, `sort_text`,
/// `filter_text`) to [`deps_core::completion::build_package_completion_fields`] — including
/// its [`deps_core::is_safe_package_name`]/[`deps_core::is_safe_version_string`] gates (issue
/// #1284: this fallback path and the primary completion path must reject the same unsafe
/// metadata and render the same fields the same way, not diverge silently) — then builds
/// `insert_text` itself, via the ecosystem's own manifest syntax
/// ([`deps_core::EcosystemBase::completion_insert_text`] — required, no default, so a new
/// ecosystem must supply its own snippet instead of silently inheriting another ecosystem's
/// syntax, see issue #118). `text_edit` is left as the base builder leaves it (`None`) — this
/// path has no known insert range, so the client falls back to inserting `insert_text` at the
/// cursor.
///
/// Returns `None` when [`deps_core::completion::build_package_completion_fields`] does (see
/// its doc for the rejection gates), or when the ecosystem's own `completion_insert_text`/
/// `fallback_bare_insert_text` rejects the metadata for an ecosystem-specific reason (a
/// Maven `groupId`/`artifactId` breakout, an unsafe Swift repository URL, GitHub Actions'
/// `owner/repo` shape).
///
/// `bare` (from `fallback_completion`'s `Ecosystem::fallback_completion_is_bare`
/// call) selects which of the two ecosystem hooks builds `insert_text`: `true`
/// routes to `Ecosystem::fallback_bare_insert_text` (the cursor already sits inside
/// open manifest markup that can only safely hold the bare candidate text — #724/
/// #728), `false` to `Ecosystem::completion_insert_text` (the normal full snippet).
///
/// `index`/`prefix` are forwarded to
/// [`deps_core::completion::build_package_completion_fields`] unchanged — issue #1294: this
/// fallback path previously hardcoded `sort_text` to the package name (alphabetical,
/// discarding the registry's relevance ranking), the same #1282 shape bug already fixed on
/// the primary completion path but missed here since this path builds its `CompletionItem`
/// independently.
fn create_package_completion_item(
    metadata: &dyn deps_core::Metadata,
    ecosystem: &dyn deps_core::Ecosystem,
    bare: bool,
    index: usize,
    prefix: &str,
) -> Option<CompletionItem> {
    let mut item = deps_core::completion::build_package_completion_fields(metadata, index, prefix)?;

    item.insert_text = Some(if bare {
        ecosystem.fallback_bare_insert_text(metadata)?
    } else {
        ecosystem.completion_insert_text(metadata)?
    });

    Some(item)
}

#[cfg(test)]
mod tests {
    #[cfg(any(
        feature = "cargo",
        feature = "pypi",
        feature = "maven",
        feature = "composer"
    ))]
    fn test_osv_checks(enabled: bool) -> OsvChecks {
        OsvChecks::resolve(enabled, deps_core::NetworkMode::Online)
    }

    use super::*;
    use crate::document::{DocumentState, ReceivedVersion};
    use crate::test_utils::test_helpers::create_test_client_and_config;
    #[cfg(any(
        feature = "cargo",
        feature = "pypi",
        feature = "maven",
        feature = "composer"
    ))]
    use deps_core::ConcreteVersion;
    use tower_lsp_server::ls_types::{
        CompletionItemKind, Position, TextDocumentIdentifier, TextDocumentPositionParams,
    };

    /// Generic test double for [`deps_core::Ecosystem`], configurable per test so
    /// `fallback_completion`/`search_packages` tests can observe (or forbid) a
    /// registry search, and control the resulting completion item's insert text,
    /// without hitting the network or depending on any real ecosystem's raw-text
    /// syntax — per-ecosystem section/prefix/insert-text syntax is now covered
    /// directly in each owning ecosystem crate (issue #722).
    struct MockEcosystem {
        ecosystem_id: deps_core::EcosystemId,
        registry: Arc<dyn deps_core::Registry>,
        /// Canned return value for `fallback_completion_prefix`, ignoring
        /// `content`/`position` entirely.
        fallback_prefix: Option<&'static str>,
        insert_text: fn(&dyn deps_core::Metadata) -> Option<String>,
        /// Canned return value for `fallback_completion_is_bare`, ignoring
        /// `content`/`position` entirely.
        is_bare: bool,
        bare_insert_text: fn(&dyn deps_core::Metadata) -> Option<String>,
    }
    impl deps_core::ecosystem::private::Sealed for MockEcosystem {}
    impl deps_core::EcosystemBase for MockEcosystem {
        fn ecosystem_id(&self) -> deps_core::EcosystemId {
            self.ecosystem_id
        }
        fn display_name(&self) -> &'static str {
            self.ecosystem_id.id()
        }
        fn manifest_filenames(&self) -> &[&'static str] {
            &["Cargo.toml"]
        }
        fn registry(&self) -> Arc<dyn deps_core::Registry> {
            Arc::clone(&self.registry)
        }
        fn fallback_completion_prefix<'a>(
            &self,
            _content: &'a str,
            _position: deps_core::position::Position,
        ) -> Option<&'a str> {
            self.fallback_prefix
        }
        fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
            (self.insert_text)(metadata)
        }
        fn fallback_completion_is_bare(
            &self,
            _content: &str,
            _position: deps_core::position::Position,
        ) -> bool {
            self.is_bare
        }
        fn fallback_bare_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
            (self.bare_insert_text)(metadata)
        }
    }

    deps_core::impl_stub_typed_ecosystem!(MockEcosystem, {
        fn completions<'a>(
            &'a self,
            _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
            _position: tower_lsp_server::ls_types::Position,
            _content: &'a str,
            _freshness: deps_core::FreshnessSettings,
        ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions> {
            Box::pin(async move { unimplemented!() })
        }
    });

    /// Default `completion_insert_text`/`fallback_bare_insert_text` for
    /// [`MockEcosystem`]: the bare package name, sufficient whenever a test only
    /// asserts on the completion item's `label` or on whether a search happened at
    /// all, not on the inserted snippet's syntax.
    fn default_insert_text(metadata: &dyn deps_core::Metadata) -> Option<String> {
        Some(metadata.name().as_str().to_string())
    }

    /// Builds a [`MockEcosystem`] with `ecosystem_id`, routing registry search through
    /// `registry`, using [`default_insert_text`].
    fn mock_ecosystem(
        ecosystem_id: deps_core::EcosystemId,
        registry: Arc<dyn deps_core::Registry>,
    ) -> Arc<dyn deps_core::Ecosystem> {
        Arc::new(MockEcosystem {
            ecosystem_id,
            registry,
            fallback_prefix: None,
            insert_text: default_insert_text,
            is_bare: false,
            bare_insert_text: default_insert_text,
        })
    }

    /// Builds a `ServerState` whose `"cargo"` ecosystem entry is a [`MockEcosystem`]
    /// routing registry search through `registry` and returning `fallback_prefix`
    /// (verbatim) from `fallback_completion_prefix`.
    fn mock_cargo_state(
        registry: Arc<dyn deps_core::Registry>,
        fallback_prefix: Option<&'static str>,
    ) -> ServerState {
        let state = ServerState::new();
        state.ecosystem_registry.register(Arc::new(MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry,
            fallback_prefix,
            insert_text: default_insert_text,
            is_bare: false,
            bare_insert_text: default_insert_text,
        }));
        state
    }

    /// Stands in for `PypiEcosystem`: overrides `package_search_is_incomplete` the same way,
    /// and `generate_completions` is deliberately `unimplemented!()` for tests that must never
    /// reach it.
    struct UncallableEcosystem;
    impl deps_core::ecosystem::private::Sealed for UncallableEcosystem {}
    impl deps_core::EcosystemBase for UncallableEcosystem {
        fn ecosystem_id(&self) -> deps_core::EcosystemId {
            deps_core::EcosystemId::Cargo
        }
        fn display_name(&self) -> &'static str {
            "cargo"
        }
        fn manifest_filenames(&self) -> &[&'static str] {
            &["Cargo.toml"]
        }
        fn registry(&self) -> Arc<dyn deps_core::Registry> {
            Arc::new(deps_core::test_util::MockRegistry::new())
        }
        fn package_search_is_incomplete(&self) -> bool {
            true
        }
        fn completion_insert_text(&self, _metadata: &dyn deps_core::Metadata) -> Option<String> {
            unimplemented!()
        }
    }

    deps_core::impl_stub_typed_ecosystem!(UncallableEcosystem, {
        fn completions<'a>(
            &'a self,
            _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
            _position: tower_lsp_server::ls_types::Position,
            _content: &'a str,
            _freshness: deps_core::FreshnessSettings,
        ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions> {
            Box::pin(async move { unimplemented!() })
        }
    });

    /// #2238: a change that stays uncommitted withholds the response before generation.
    #[test]
    fn completion_is_not_generated_when_a_change_stays_pending() {
        deps_core::test_util::block_on_guarded_with(
            tokio::runtime::Builder::new_current_thread().start_paused(true),
            async {
                let state = Arc::new(ServerState::new());
                state
                    .ecosystem_registry
                    .register(Arc::new(UncallableEcosystem));
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let manifest = crate::test_utils::manifest_of(&Arc::new(UncallableEcosystem), &url);
                let mut doc = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    String::new(),
                    manifest,
                );
                doc.set_version(Some(1));
                state.update_document(uri.clone(), doc);
                state.record_received_version(&uri, ReceivedVersion::new(2));

                let params = CompletionParams {
                    text_document_position: TextDocumentPositionParams {
                        text_document: TextDocumentIdentifier { uri },
                        position: Position::new(0, 0),
                    },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                    context: None,
                };
                let (client, config) = create_test_client_and_config();

                let result = handle_completion(state, params, client, config).await;

                assert_eq!(result, Some(withheld_response()));
            },
        );
    }

    #[test]
    fn completion_withholds_items_while_an_open_or_cold_start_is_in_flight() {
        deps_core::test_util::block_on_guarded(async {
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let params = || CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri: uri.clone() },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let state = Arc::new(ServerState::new());
            let _open = state.reserve_open(&uri);
            let (client, config) = create_test_client_and_config();
            let during_open = handle_completion(Arc::clone(&state), params(), client, config).await;

            let state = Arc::new(ServerState::new());
            let _cold_start = state.try_reserve_cold_start(&uri).unwrap();
            let (client, config) = create_test_client_and_config();
            let during_cold_start =
                handle_completion(Arc::clone(&state), params(), client, config).await;

            assert_eq!(during_open, Some(withheld_response()));
            assert_eq!(during_cold_start, Some(withheld_response()));
        });
    }

    #[test]
    fn test_completion_returns_empty_for_missing_document() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_completion(state, params, client, config).await;
            // With cold start support, missing documents trigger background load and
            // return empty completions for the first request, collapsing to `None`.
            assert!(result.is_none());
        });
    }

    /// #419 S1 regression, still required after #427: the document-not-loaded/
    /// load-failed early return never reaches `generate_completions` — there is no
    /// completion context yet to compute a precise per-call `is_incomplete` from
    /// (see [`Completions`](deps_core::completion::Completions)) — but it must still
    /// report `isIncomplete: true` for an ecosystem whose package-name search (the
    /// only kind `fallback_completion` could otherwise have produced) is truncated,
    /// via [`Ecosystem::package_search_is_incomplete`]. `None` serializes as LSP
    /// `null`, which carries no `isIncomplete` and would leave the client with
    /// nothing to invalidate on the next keystroke.
    #[test]
    fn test_completion_missing_document_reports_incomplete_for_flagged_ecosystem() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            state
                .ecosystem_registry
                .register(Arc::new(UncallableEcosystem));
            // Deliberately never inserted into `state.documents`: the document-load below
            // must time out/fail against a nonexistent file.
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_completion(state, params, client, config).await;
            match result {
                Some(CompletionResponse::List(list)) => {
                    assert!(list.is_incomplete);
                    assert!(list.items.is_empty());
                }
                other => panic!("expected List{{is_incomplete:true, items:[]}}, got {other:?}"),
            }
        });
    }

    #[cfg(feature = "cargo")]
    #[test]
    fn test_completion_delegates_to_ecosystem() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0\"".to_string();

            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();

            let doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc);

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(1, 9),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let _result = handle_completion(state, params, client, config).await;
        });
    }

    /// Issue #1517 (the P0 this fix addresses, live-verified against a real npm/OSV.dev
    /// scenario with `probe1517.py` before this test was added): a completion item whose
    /// version matches a dependency's OSV-flagged `latest` must be demoted (never preselected,
    /// tagged deprecated, sorted last) and get an explanatory `detail` suffix. Issue #1524
    /// extends the same test: a *different*, non-latest item whose own candidate status is
    /// independently verified clean must be left untouched — proving the two lookups
    /// (`latest_verdict` for the latest item, `candidate_verdict` for every other one) are
    /// each consulted correctly, not that non-latest items are skipped entirely.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_demotes_flagged_item() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, LatestStatusMap, UpgradeStatus,
                VulnSeverity,
            };
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            let mut latest_status = LatestStatusMap::new();
            latest_status.insert(
                deps_core::test_util::vuln_key("serde"),
                UpgradeStatus::CandidateVulnerable {
                    version: ConcreteVersion::new("1.2.0"),
                    advisory_ids: Capped::new(
                        vec![deps_core::test_util::osv_id("MAL-2026-00001")],
                        1,
                    ),
                    worst_severity: Some(VulnSeverity::Malicious),
                    via_sibling_tags: None,
                },
            );
            doc.update_latest_status(latest_status);

            // #1524: the non-latest "1.0.0" item is independently verified clean, so it must stay
            // untouched — distinct from `test_apply_osv_latest_verdict_to_completions_fails_closed_before_phase_b`
            // below, which deliberately leaves this map empty to prove the fail-closed default.
            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("serde"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("1.0.0"),
                        UpgradeStatus::CandidateClean {
                            version: ConcreteVersion::new("1.0.0"),
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            let mut items = vec![
                CompletionItem {
                    label: "1.2.0 (latest)".to_string(),
                    insert_text: Some("1.2.0".to_string()),
                    sort_text: Some("00000".to_string()),
                    preselect: Some(true),
                    ..Default::default()
                },
                CompletionItem {
                    label: "1.0.0".to_string(),
                    insert_text: Some("1.0.0".to_string()),
                    sort_text: Some("00001".to_string()),
                    preselect: Some(false),
                    ..Default::default()
                },
            ];

            // Column 9 sits inside the `"1.0.0"` version range, matching
            // `test_completion_delegates_to_ecosystem`'s identical position for this same fixture.
            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 9),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(false),
                "the flagged latest item must never stay preselected"
            );
            assert_eq!(
                items[0].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "got: {:?}",
                items[0].tags
            );
            assert!(
                items[0]
                    .sort_text
                    .as_deref()
                    .is_some_and(|s| s.starts_with('~')),
                "must sort after every non-flagged item: {:?}",
                items[0].sort_text
            );
            assert!(
                items[0]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("MAL-2026-00001")),
                "got: {:?}",
                items[0].detail
            );

            assert_eq!(
                items[1].preselect,
                Some(false),
                "the non-flagged item's own fields must be untouched"
            );
            assert!(items[1].tags.is_none(), "got: {:?}", items[1].tags);
            assert_eq!(items[1].sort_text.as_deref(), Some("00001"));
        });
    }

    /// Issue #1517 critique S1 (fail-open #1): before this fix, an absent `latest_status`
    /// map entry (the pre-phase-B window, or simply a dependency phase B has not gotten to
    /// yet) left the preselected "latest" item completely untouched, because the old
    /// implementation returned early whenever `doc.signals.latest_status.get(&key)` had no
    /// entry. `latest_verdict` treats a present-but-empty map's absent entry as `Unverified`
    /// (fail closed, per its own doc), so the fix must demote the item exactly the same way a
    /// confirmed-flagged one would be, before phase B has ever run.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_fails_closed_before_phase_b() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            // Deliberately never calls `update_latest_status`: `doc.signals.latest_status`
            // stays at its default, empty `LatestStatusMap` — the exact pre-phase-B state.
            let doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "1.2.0 (latest)".to_string(),
                insert_text: Some("1.2.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(true),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 9),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(false),
                "an unverified latest (no phase-B entry yet) must never stay preselected"
            );
            assert!(
                items[0]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("not yet verified")),
                "got: {:?}",
                items[0].detail
            );
        });
    }

    /// The OSV gate must find the cursor's dependency in the formatted view by declaration, not
    /// by storage: here `dependencies()` and `own_dependencies()` are separate allocations.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_matches_dependency_across_storage() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
            use deps_core::position::{Position as DepPosition, Range};

            #[derive(Clone)]
            struct Dep {
                name: deps_core::PackageName,
                req: deps_core::VersionReq,
            }
            fn name_range() -> Range {
                Range::new(DepPosition::new(1, 0), DepPosition::new(1, 5))
            }
            fn version_range() -> Range {
                Range::new(DepPosition::new(1, 8), DepPosition::new(1, 15))
            }
            deps_core::impl_unprobed_dependency!(Dep);
            impl deps_core::Dependency for Dep {
                fn name(&self) -> &deps_core::PackageName {
                    &self.name
                }
                fn name_range(&self) -> Range {
                    name_range()
                }
                fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
                    Some(&self.req)
                }
                fn version_range(&self) -> Option<Range> {
                    Some(version_range())
                }
                fn source(&self) -> deps_core::parser::DependencySource {
                    deps_core::parser::DependencySource::Registry
                }
            }
            struct TwoStorages {
                uri: url::Url,
                own: Vec<Dep>,
                shadow: Vec<Dep>,
            }
            impl deps_core::ParseResult for TwoStorages {
                fn dependencies(&self) -> Vec<&dyn deps_core::Dependency> {
                    self.shadow
                        .iter()
                        .map(|dep| dep as &dyn deps_core::Dependency)
                        .collect()
                }
                fn workspace_root(&self) -> Option<&std::path::Path> {
                    None
                }
                fn uri(&self) -> &url::Url {
                    &self.uri
                }
            }
            impl deps_core::TypedParseResult for TwoStorages {
                type Dep = Dep;
                fn own_dependencies(&self) -> &[Dep] {
                    &self.own
                }
            }

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let dep = Dep {
                name: deps_core::PackageName::new("serde"),
                req: deps_core::VersionReq::new("=1.0.0"),
            };
            let manifest = deps_core::test_util::stub_document_with(
                TwoStorages {
                    uri: url,
                    own: vec![dep.clone()],
                    shadow: vec![dep],
                },
                deps_core::test_util::StubFormatter::new().for_dependency::<Dep>(),
                EcosystemId::Cargo,
            );
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, String::new(), manifest);
            let mut latest_status = LatestStatusMap::new();
            latest_status.insert(
                deps_core::test_util::vuln_key("serde"),
                UpgradeStatus::CandidateVulnerable {
                    version: ConcreteVersion::new("1.2.0"),
                    advisory_ids: Capped::new(
                        vec![deps_core::test_util::osv_id("MAL-2026-00001")],
                        1,
                    ),
                    worst_severity: Some(VulnSeverity::Malicious),
                    via_sibling_tags: None,
                },
            );
            doc.update_latest_status(latest_status);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "1.2.0 (latest)".to_string(),
                insert_text: Some("1.2.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(true),
                ..Default::default()
            }];
            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 10),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert!(
                items[0]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("flagged by OSV")),
                "the dependency must be matched, giving a flagged verdict rather than the \
             fail-closed unverified one: {:?}",
                items[0].detail
            );
        });
    }

    /// Issue #1517 critique S1 (fail-open #2): before this fix, an item was only demoted when
    /// its version *equaled* the map entry's own recorded version — a live "latest" that had
    /// since diverged from a stale `CandidateClean` entry (e.g. the registry published a new
    /// release after phase B last ran) passed through untouched. Calling `latest_verdict`
    /// directly treats this version mismatch as `Unverified` (fail closed) regardless of which
    /// direction the mismatch runs.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_fails_closed_on_stale_clean_entry() {
        use deps_core::osv::{LatestStatusMap, UpgradeStatus};

        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            // Stale: phase B last checked "1.1.0" and found it clean, but the registry has since
            // published "1.2.0" — the item completion is about to offer as "latest" now.
            let mut latest_status = LatestStatusMap::new();
            latest_status.insert(
                deps_core::test_util::vuln_key("serde"),
                UpgradeStatus::CandidateClean {
                    version: ConcreteVersion::new("1.1.0"),
                },
            );
            doc.update_latest_status(latest_status);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "1.2.0 (latest)".to_string(),
                insert_text: Some("1.2.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(true),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 9),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(false),
                "a live latest diverged from a stale clean entry must never stay preselected"
            );
        });
    }

    /// Impl-critic M1 (#1524): no item in `items` looks like "the latest" (no `preselect: true`,
    /// no `"(latest)"`-suffixed label — e.g. `select_latest_matching` returned `None`, or an
    /// unsafe registry string was filtered out by `is_safe_version_string` before this ever
    /// ran), but the cursor is genuinely on a dependency's version range. Every item must still
    /// be gated via `candidate_verdict` — the pre-fix code used item *shape* as its gate and
    /// left every item ungated in exactly this case, the same fail-open bug class #1524 itself
    /// fixes for code actions.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_gates_every_item_when_none_looks_like_latest() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, UpgradeStatus, VulnSeverity,
            };

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("serde"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("1.2.0"),
                        UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::new("1.2.0"),
                            advisory_ids: Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-00002")],
                                1,
                            ),
                            worst_severity: Some(VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            // Neither item is preselected or "(latest)"-suffixed — the exact shape the pre-fix
            // code's own gate required to run at all.
            let mut items = vec![
                CompletionItem {
                    label: "1.2.0".to_string(),
                    insert_text: Some("1.2.0".to_string()),
                    sort_text: Some("00000".to_string()),
                    preselect: Some(false),
                    ..Default::default()
                },
                CompletionItem {
                    label: "1.1.0".to_string(),
                    insert_text: Some("1.1.0".to_string()),
                    sort_text: Some("00001".to_string()),
                    preselect: Some(false),
                    ..Default::default()
                },
            ];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 9),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "the flagged item must be demoted even though no item in `items` looks like \
             \"the latest\": {:?}",
                items[0].tags
            );
            assert!(
                items[1].tags.is_none(),
                "an independently unverified item (no candidate_status entry for it) is demoted \
             via sort/detail, but not tagged DEPRECATED (impl-critic S2): {:?}",
                items[1].tags
            );
            assert!(
                items[1]
                    .sort_text
                    .as_deref()
                    .is_some_and(|s| s.starts_with('~')),
                "must still be demoted in sort order: {:?}",
                items[1].sort_text
            );
        });
    }

    /// When OSV checking does not apply to this scan at all (`vulnerabilities_enabled` false,
    /// mirroring `policy.diagnostics.vulnerabilities_enabled && network.is_online()` resolving
    /// to false),
    /// the verdict must be `NotApplicable`, not `Unverified` — the preselected item is left
    /// exactly as the ecosystem produced it, matching every other renderer's identical gate.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_not_applicable_when_disabled() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "1.2.0 (latest)".to_string(),
                insert_text: Some("1.2.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(true),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 9),
                test_osv_checks(false),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(true),
                "OSV disabled/offline must resolve to NotApplicable, leaving the item untouched"
            );
            assert!(items[0].tags.is_none());
        });
    }

    /// Impl-critic N3 (#1524): the S5 fail-closed fallback (a dependency-lookup miss marks
    /// every item `Unverified`) must not fire when OSV checking is disabled/offline — that
    /// combination is still `NotApplicable`, never `Unverified`, the same distinction
    /// `test_apply_osv_latest_verdict_to_completions_not_applicable_when_disabled` covers for
    /// the lookup-succeeds case. Uses a position with no dependency in the document at all
    /// (empty content) to force the lookup miss that would otherwise trigger the fail-closed
    /// path.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_lookup_miss_stays_not_applicable_when_disabled()
    {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            assert!(
                parse_result.dependencies().is_empty(),
                "fixture must have no dependency to guarantee a lookup miss"
            );
            let doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "1.2.0 (latest)".to_string(),
                insert_text: Some("1.2.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(true),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(0, 0),
                test_osv_checks(false),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(true),
                "disabled + lookup miss must still resolve to NotApplicable, not fail closed to \
             Unverified: {:?}",
                items[0]
            );
            assert!(items[0].tags.is_none());
            assert_eq!(items[0].sort_text.as_deref(), Some("00000"));
            assert!(items[0].detail.is_none());
        });
    }

    /// Issue #1524's original repro: `feed-widget-helper` pinned at "1.0.4", with both an
    /// intermediate candidate ("1.0.6") and the registry's "latest" ("1.0.8") independently
    /// flagged by OSV. Unlike `test_apply_osv_latest_verdict_to_completions_demotes_flagged_item`
    /// (which proves a *non-flagged* non-latest item stays untouched), this proves a
    /// *flagged* non-latest item is itself demoted via `candidate_verdict` — not only the
    /// item identified as "latest" via `latest_verdict`.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_demotes_flagged_non_latest_item() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, LatestStatusMap, UpgradeStatus,
                VulnSeverity,
            };

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nfeed-widget-helper = \"1.0.4\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            let mut latest_status = LatestStatusMap::new();
            latest_status.insert(
                deps_core::test_util::vuln_key("feed-widget-helper"),
                UpgradeStatus::CandidateVulnerable {
                    version: ConcreteVersion::new("1.0.8"),
                    advisory_ids: Capped::new(
                        vec![deps_core::test_util::osv_id("MAL-2026-16332")],
                        1,
                    ),
                    worst_severity: Some(VulnSeverity::Malicious),
                    via_sibling_tags: None,
                },
            );
            doc.update_latest_status(latest_status);

            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("feed-widget-helper"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("1.0.6"),
                        UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::new("1.0.6"),
                            advisory_ids: Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-16331")],
                                1,
                            ),
                            worst_severity: Some(VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            let mut items = vec![
                CompletionItem {
                    label: "1.0.8 (latest)".to_string(),
                    insert_text: Some("1.0.8".to_string()),
                    sort_text: Some("00000".to_string()),
                    preselect: Some(true),
                    ..Default::default()
                },
                CompletionItem {
                    label: "1.0.6".to_string(),
                    insert_text: Some("1.0.6".to_string()),
                    sort_text: Some("00001".to_string()),
                    preselect: Some(false),
                    ..Default::default()
                },
            ];

            // Column 24 sits inside the `"1.0.4"` version range.
            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(1, 24),
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(false),
                "the flagged latest item must never stay preselected"
            );
            assert_eq!(
                items[1].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "the flagged non-latest candidate must be demoted via candidate_verdict, not just \
             the one identified as latest: {:?}",
                items[1].tags
            );
            assert!(
                items[1]
                    .sort_text
                    .as_deref()
                    .is_some_and(|s| s.starts_with('~')),
                "must sort after any non-flagged item: {:?}",
                items[1].sort_text
            );
            assert!(
                items[1]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("MAL-2026-16331")),
                "got: {:?}",
                items[1].detail
            );
        });
    }

    /// Impl-critic S4 (#1524): PyPI's `is_position_on_dependency` override
    /// (`deps-pypi/src/formatter.rs`) widens the span to `name_range.start - 2` through
    /// `version_range.end + 2`, so a cursor on the *package name* — a genuine
    /// `CompletionOrigin::PackageName` completion, not a version one — still satisfies it.
    /// Before the `origin`-based gate, this meant every package-name completion item on
    /// PyPI (and Composer, same shape) would have been demoted/flagged on every keystroke
    /// while vulnerabilities checking is enabled (the default): a UX regression, not a
    /// fail-open security bug, but still wrong. Passing `CompletionOrigin::PackageName`
    /// (what `handle_completion` would actually determine for this cursor position) must
    /// leave every item untouched, even though `is_position_on_dependency` alone would
    /// have matched and even though `candidate_status` holds a malicious verdict for this
    /// exact dependency name.
    #[cfg(feature = "pypi")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_untouched_for_pypi_package_name_completion() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, UpgradeStatus, VulnSeverity,
            };

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/requirements.txt");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "requests==2.28.0\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Pypi)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Pypi, content, parse_result);

            // A malicious verdict for "requests" itself, so this test would fail loudly (a
            // demoted/flagged item) if the `origin` gate were ever removed or bypassed, rather
            // than passing vacuously because there was nothing to demote.
            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("requests"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("2.31.0"),
                        UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::new("2.31.0"),
                            advisory_ids: Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-00003")],
                                1,
                            ),
                            worst_severity: Some(VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            let mut items = vec![CompletionItem {
                label: "requests".to_string(),
                insert_text: Some("requests".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(false),
                ..Default::default()
            }];

            // Character 3 ("req|uests") sits squarely inside the package-name span PyPI's
            // `is_position_on_dependency` widens to also cover, not inside a version range.
            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                Position::new(0, 3),
                test_osv_checks(true),
                CompletionOrigin::PackageName,
                &mut items,
            );

            assert_eq!(items[0].preselect, Some(false));
            assert!(
                items[0].tags.is_none(),
                "a package-name completion item must never be gated: {:?}",
                items[0].tags
            );
            assert_eq!(items[0].sort_text.as_deref(), Some("00000"));
            assert!(items[0].detail.is_none());
        });
    }

    /// Impl-critic S5 (#1524), live-verified against real Maven Central + OSV.dev: a
    /// self-closing `<version/>` tag has no version *text*, so its `version_range()` is a
    /// zero-width range (see `deps-maven`'s own
    /// `test_generate_completions_offers_completion_for_self_closing_version_tag`) sitting at
    /// exactly one point — right after `<version`, before `/>`. A cursor anywhere else inside
    /// the visually self-closing tag (e.g. right after the opening `<`, well before that
    /// zero-width point) fails pass 1 of the lookup, exactly like `deps-maven`'s own
    /// `complete_self_closing_version` dispatch does — which is why it falls back to the
    /// same-line pass 2 via `literal_version_dependency`, not `is_position_on_dependency`
    /// (whose default has no pass 2 at all). Before this fix, the OSV-verdict gate used
    /// `is_position_on_dependency` directly, missed here, and returned early — every
    /// completion item, including the malicious one, passed through completely untouched.
    #[cfg(feature = "maven")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_gates_self_closing_maven_version_tag() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, UpgradeStatus, VulnSeverity,
            };

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/pom.xml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "<project>\n  <dependencies>\n    <dependency>\n      \
                       <groupId>org.example</groupId>\n      \
                       <artifactId>evil-lib</artifactId>\n      \
                       <version/>\n    </dependency>\n  </dependencies>\n</project>"
                .to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Maven)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let dep = &parse_result.dependencies()[0];
            assert_eq!(dep.name().as_str(), "org.example:evil-lib");
            let version_range = dep
                .version_range()
                .expect("self-closing <version/> must still yield a zero-width range");
            assert_eq!(version_range.start, version_range.end);
            let mut doc = DocumentState::new_from_parse_result(
                EcosystemId::Maven,
                content.clone(),
                parse_result,
            );

            let mut latest_status = deps_core::osv::LatestStatusMap::new();
            latest_status.insert(
                deps_core::test_util::vuln_key("org.example:evil-lib"),
                UpgradeStatus::CandidateVulnerable {
                    version: ConcreteVersion::new("9.9.9"),
                    advisory_ids: Capped::new(
                        vec![deps_core::test_util::osv_id("MAL-2026-00004")],
                        1,
                    ),
                    worst_severity: Some(VulnSeverity::Malicious),
                    via_sibling_tags: None,
                },
            );
            doc.update_latest_status(latest_status);
            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("org.example:evil-lib"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("9.8.0"),
                        UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::new("9.8.0"),
                            advisory_ids: Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-00005")],
                                1,
                            ),
                            worst_severity: Some(VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            // One character before the zero-width point `version_range()` sits at (right after
            // `<version`, before `/>`) — still visually inside the self-closing tag, but landing
            // in `n` of `versio[n]` rather than exactly on the point pass 1 requires, so pass 1
            // misses and this must fall through to pass 2.
            let position = Position::new(
                version_range.start.line,
                version_range.start.character.saturating_sub(1),
            );

            let mut items = vec![
                CompletionItem {
                    label: "9.9.9 (latest)".to_string(),
                    insert_text: Some("9.9.9".to_string()),
                    sort_text: Some("00000".to_string()),
                    preselect: Some(true),
                    ..Default::default()
                },
                CompletionItem {
                    label: "9.8.0".to_string(),
                    insert_text: Some("9.8.0".to_string()),
                    sort_text: Some("00001".to_string()),
                    preselect: Some(false),
                    ..Default::default()
                },
            ];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                position,
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].preselect,
                Some(false),
                "the flagged latest item must never stay preselected, even behind a self-closing \
             <version/> tag: {:?}",
                items[0]
            );
            assert_eq!(
                items[0].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "got: {:?}",
                items[0].tags
            );
            assert_eq!(
                items[1].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "the non-latest candidate must be demoted via candidate_verdict too: {:?}",
                items[1].tags
            );
        });
    }

    /// Issue #1534: Composer's `PackageRendering::format_version_for_completion` (#1435 S3)
    /// may rewrite `insert_text` to preserve a typed `v`-prefix style (e.g. `"v1.0.0"`), a
    /// value that never equals the bare registry version (`"1.0.0"`) OSV's phase B actually
    /// keyed `candidate_status` against. Before this fix, the verdict lookup was keyed on
    /// `insert_text` first, so every Composer item failed to match and was demoted as
    /// `Unverified` regardless of its real, independently-verified-clean status. `label` is
    /// never touched by that styling step (`build_version_completion` sets it to the raw
    /// registry version unconditionally), so keying on it instead must let this item match
    /// and stay untouched.
    #[cfg(feature = "composer")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_matches_composer_v_prefixed_insert_text() {
        use deps_core::osv::{CandidateStatusMap, CandidateStatuses, UpgradeStatus};

        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/composer.json");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = r#"{"require": {"vendor/package": "^1.0.0"}}"#.to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Composer)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let dep = &parse_result.dependencies()[0];
            let position: Position = dep.version_range().unwrap().end.into();
            let mut doc = DocumentState::new_from_parse_result(
                EcosystemId::Composer,
                content.clone(),
                parse_result,
            );

            // Phase B verified the bare "1.0.0" as clean — the actual key its check ran against,
            // independent of whatever `insert_text` styling later does with it.
            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("vendor/package"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("1.0.0"),
                        UpgradeStatus::CandidateClean {
                            version: ConcreteVersion::new("1.0.0"),
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            // `insert_text` styled with Composer's `v`-prefix — never equal to the bare "1.0.0"
            // the `candidate_status` map above (and OSV itself) was keyed against.
            let mut items = vec![CompletionItem {
                label: "1.0.0".to_string(),
                insert_text: Some("v1.0.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(false),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                position,
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert!(
                items[0].tags.is_none(),
                "a v-prefixed insert_text must not prevent the label's bare version from matching \
             a verified-clean candidate_status entry: {:?}",
                items[0].tags
            );
            assert_eq!(items[0].sort_text.as_deref(), Some("00000"));
            assert!(items[0].detail.is_none(), "got: {:?}", items[0].detail);
        });
    }

    /// Impl-critic S5's second regression case: a default-dispatch ecosystem (Cargo, which
    /// never overrides `is_position_on_dependency`) where the completion-context scanner's
    /// cursor lands just *before* the dependency's own `version_range` (the exact same-line
    /// pass-2 boundary case `deps-core`'s own
    /// `test_literal_version_dependency_same_line_fallback_rescues_single_dependency_at_version_range_boundary`
    /// covers at the shared-logic unit level) — proving the `deps-lsp` integration actually
    /// benefits from that fallback too, not only ecosystems with their own
    /// `is_position_on_dependency` override.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_apply_osv_latest_verdict_to_completions_gates_position_just_before_version_range() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::osv::{
                CandidateStatusMap, CandidateStatuses, Capped, UpgradeStatus, VulnSeverity,
            };
            use tower_lsp_server::ls_types::Range;

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let dep = &parse_result.dependencies()[0];
            let version_range: Range = dep
                .version_range()
                .expect("declared version has a range")
                .into();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            let mut candidate_status = CandidateStatusMap::new();
            candidate_status.insert(
                deps_core::test_util::vuln_key("serde"),
                CandidateStatuses::PerVersion(
                    std::iter::once((
                        ConcreteVersion::new("0.5.0"),
                        UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::new("0.5.0"),
                            advisory_ids: Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-00006")],
                                1,
                            ),
                            worst_severity: Some(VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    ))
                    .collect(),
                ),
            );
            doc.update_candidate_status(candidate_status);
            state.update_document(uri.clone(), doc);

            // One character before `version_range.start` — `position_in_range` (pass 1) requires
            // `position.character >= range.start.character` on the start line, so this deliberately
            // misses pass 1 and must fall through to the same-line pass 2.
            let position = Position::new(
                version_range.start.line,
                version_range.start.character.saturating_sub(1),
            );

            let mut items = vec![CompletionItem {
                label: "0.5.0".to_string(),
                insert_text: Some("0.5.0".to_string()),
                sort_text: Some("00000".to_string()),
                preselect: Some(false),
                ..Default::default()
            }];

            apply_osv_latest_verdict_to_completions(
                &state,
                &uri,
                position,
                test_osv_checks(true),
                CompletionOrigin::Version,
                &mut items,
            );

            assert_eq!(
                items[0].tags,
                Some(vec![CompletionItemTag::DEPRECATED]),
                "a position just outside version_range must still resolve via the same-line \
             pass-2 fallback, not fail closed to a blanket Unverified/untouched result: {:?}",
                items[0].tags
            );
            assert!(
                items[0]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("MAL-2026-00006")),
                "got: {:?}",
                items[0].detail
            );
        });
    }

    /// #319 liveness regression: `handle_completion` must release the DashMap shard
    /// `Ref` on the document *before* entering the `COMPLETION_SEARCH_TIMEOUT`-bounded
    /// await, so a concurrent `documents.get_mut` on the same URI (e.g. a `didChange`)
    /// is never blocked behind an in-flight (or stuck) registry-backed search.
    ///
    /// `BlockingEcosystem::completions` waits on a `Barrier` before blocking
    /// forever (`std::future::pending`), standing in for a registry call that never
    /// returns — the worst case for a shard `Ref` held across the search. The test
    /// only proceeds to race the writer once that future has demonstrably started
    /// executing (via the barrier), which — pre-fix — would still be *after* the old
    /// code's `let doc = state.get_document(uri)?;` acquisition but *before* its
    /// `drop(doc)`, since that drop ran only once the whole timeout resolved. A
    /// concurrent write racing here would previously deadlock against the `parking_lot`
    /// shard guard for the life of the (never-resolving) search; post-fix it must
    /// complete almost immediately, since the `Ref` was already dropped before the
    /// search was ever awaited.
    #[test]
    fn test_concurrent_document_write_not_blocked_by_in_flight_completion_search() {
        deps_core::test_util::block_on_guarded_with(
            tokio::runtime::Builder::new_multi_thread().worker_threads(4),
            async {
                use crate::test_utils::blocking_ecosystem::{BlockingEcosystem, BlockingHook};

                use tokio::sync::Barrier;

                let state = Arc::new(ServerState::new());
                let started = Arc::new(Barrier::new(2));
                let blocking = Arc::new(BlockingEcosystem {
                    started: Arc::clone(&started),
                    hook: BlockingHook::Completions,
                });
                state.ecosystem_registry.register(blocking.clone());

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
                let manifest = blocking.manifest(&url);
                let doc =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
                state.update_document(uri.clone(), doc);

                let (client, config) = create_test_client_and_config();

                let completion_task = tokio::spawn({
                    let state = Arc::clone(&state);
                    let uri = uri.clone();
                    async move {
                        let params = CompletionParams {
                            text_document_position: TextDocumentPositionParams {
                                text_document: TextDocumentIdentifier { uri },
                                position: Position::new(1, 9),
                            },
                            work_done_progress_params: Default::default(),
                            partial_result_params: Default::default(),
                            context: None,
                        };
                        handle_completion(state, params, client, config).await
                    }
                });

                // Block until `handle_completion` has actually reached the search-bound await
                // before racing the writer below.
                started.wait().await;

                // Spawned as its own task deliberately: `DashMap::get_mut` blocks the OS thread
                // synchronously on a `parking_lot` lock with no `.await` point of its own, so
                // wrapping it directly in `tokio::time::timeout` wouldn't work — a `Future::poll`
                // that never returns can't be preempted between polls. Spawning gives the *join*
                // a real async yield point for the timeout below to race against.
                let write_task = tokio::spawn({
                    let state = Arc::clone(&state);
                    let uri = uri.clone();
                    async move {
                        state.documents.get_mut(&uri).unwrap().set_loading();
                    }
                });
                let write_result =
                    tokio::time::timeout(std::time::Duration::from_millis(500), write_task).await;

                completion_task.abort();

                assert!(
                    write_result.is_ok(),
                    "#319 regression: a concurrent documents.get_mut on the same URI must not \
             block on an in-flight completion search — the DashMap shard Ref must be \
             dropped before the COMPLETION_SEARCH_TIMEOUT-bounded await, not after it"
                );
            },
        );
    }

    /// Issue #227 tester gap: `build_version_completion`'s `label_details`
    /// present/absent-when-`freshness.is_enabled()`-toggles behavior is already unit-tested
    /// directly in `deps_core::completion` — this test covers the piece that isn't: that
    /// `handle_completion` (`completion.rs:47`) re-reads `config.policy.freshness` on *every*
    /// call, so a `workspace/didChangeConfiguration`-driven config update (simulated here
    /// by writing directly to the shared `Arc<RwLock<DepsConfig>>`, exactly what
    /// `Backend::did_change_configuration` does) changes completion's age-suffix presence
    /// on the very next request, with no server restart and no re-opening the document.
    #[test]
    fn test_completion_freshness_enabled_live_reload_changes_label_details_on_next_request() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::Registry;
            use deps_core::ecosystem::private::Sealed;

            use tower_lsp_server::ls_types::CompletionItemLabelDetails;

            /// Stands in for a real ecosystem's `generate_completions`, echoing whatever
            /// `freshness.is_enabled()` it was called with into `label_details` — exactly the
            /// signal real ecosystems derive from `build_version_completion`, without
            /// needing a real registry fetch or parsed manifest.
            struct FreshnessEchoEcosystem;
            impl Sealed for FreshnessEchoEcosystem {}
            impl deps_core::EcosystemBase for FreshnessEchoEcosystem {
                fn ecosystem_id(&self) -> deps_core::EcosystemId {
                    deps_core::EcosystemId::Cargo
                }
                fn display_name(&self) -> &'static str {
                    "cargo"
                }
                fn manifest_filenames(&self) -> &[&'static str] {
                    &["Cargo.toml"]
                }
                fn registry(&self) -> Arc<dyn Registry> {
                    Arc::new(deps_core::test_util::MockRegistry::new())
                }
                fn completion_insert_text(
                    &self,
                    _metadata: &dyn deps_core::Metadata,
                ) -> Option<String> {
                    unimplemented!()
                }
            }

            deps_core::impl_stub_typed_ecosystem!(FreshnessEchoEcosystem, {
                fn completions<'a>(
                    &'a self,
                    _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                    _position: tower_lsp_server::ls_types::Position,
                    _content: &'a str,
                    freshness: deps_core::FreshnessSettings,
                ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions>
                {
                    Box::pin(async move {
                        vec![CompletionItem {
                            label: "1.0.0".to_string(),
                            kind: Some(CompletionItemKind::VALUE),
                            label_details: freshness.is_enabled().then(|| {
                                CompletionItemLabelDetails {
                                    detail: Some("  1 hour ago".to_string()),
                                    description: None,
                                }
                            }),
                            ..Default::default()
                        }]
                        .into()
                    })
                }
            });

            let state = Arc::new(ServerState::new());
            // Overwrites the real Cargo ecosystem for this state instance only.
            let ecosystem = Arc::new(FreshnessEchoEcosystem);
            state.ecosystem_registry.register(ecosystem.clone());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
            let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
            let doc = DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
            state.update_document(uri.clone(), doc);

            let params = || CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri: uri.clone() },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            assert!(
                config.read().await.policy.freshness.enabled,
                "default config ships freshness enabled"
            );

            let before = handle_completion(
                Arc::clone(&state),
                params(),
                client.clone(),
                Arc::clone(&config),
            )
            .await
            .expect("completion response");
            let CompletionResponse::Array(items) = before else {
                panic!("expected an array response");
            };
            assert!(
                items[0].label_details.is_some(),
                "freshness enabled by default: label_details must be present"
            );

            // Exactly what `Backend::did_change_configuration` does to the stored config —
            // no document reload, no server restart.
            config.write().await.policy.freshness.enabled = false;

            let after = handle_completion(state, params(), client, config)
                .await
                .expect("completion response");
            let CompletionResponse::Array(items) = after else {
                panic!("expected an array response");
            };
            assert!(
                items[0].label_details.is_none(),
                "freshness disabled via live-reload: label_details must disappear on the very \
             next completion request"
            );
        });
    }

    #[test]
    fn test_fallback_triggered_when_parse_fails() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let content = r"[dependencies]
ser"
            .to_string();

            let doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, content.clone());
            state.update_document(uri.clone(), doc);

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(1, 3), // After "ser"
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_completion(state, params, client, config).await;
            drop(result);
        });
    }

    /// A single CJK character is 3 bytes, so a byte-length guard `prefix.len() < 2`
    /// would wrongly let it reach the registry; `search` panics here so the test fails
    /// loudly if the char-count guard regresses instead of silently returning empty
    /// either way.
    #[test]
    fn test_fallback_completion_rejects_single_cjk_char_prefix() {
        deps_core::test_util::block_on_guarded(async {
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Panic(
                        "guard must short-circuit before reaching registry search",
                    ),
                )),
                Some("日"),
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(1, 1), "unused")
                    .await;
            assert!(items.is_empty());
        });
    }

    /// #739 regression: the fallback path used to hand-roll only the lower half of
    /// [`is_valid_completion_prefix_len`]'s guard (`< 2 chars`), dropping its 200-char
    /// upper bound entirely — an unbounded prefix (e.g. from one huge malformed
    /// manifest line) would then flow into logging and into `registry.search`'s
    /// outbound request/cache key. `search` panics here so the test fails loudly if
    /// the upper bound regresses.
    #[test]
    fn test_fallback_completion_rejects_prefix_over_200_chars() {
        deps_core::test_util::block_on_guarded(async {
            let long_prefix: &'static str = Box::leak("a".repeat(201).into_boxed_str());
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Panic(
                        "guard must short-circuit before reaching registry search",
                    ),
                )),
                Some(long_prefix),
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(0, 0), "unused")
                    .await;
            assert!(items.is_empty());
        });
    }

    /// M2 (critic, #739 follow-up): the 201-char rejection test above alone would still
    /// pass if the guard regressed from the inclusive `(2..=200)` to an exclusive
    /// `(2..200)` range — this pins the boundary from the other side, asserting a prefix
    /// of exactly 200 chars is still accepted and reaches the registry.
    #[test]
    fn test_fallback_completion_accepts_prefix_at_200_char_boundary() {
        deps_core::test_util::block_on_guarded(async {
            let boundary_prefix: &'static str = Box::leak("a".repeat(200).into_boxed_str());
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Results(vec![
                        deps_core::test_util::MockMetadata::new("serde", "1.0.0"),
                    ]),
                )),
                Some(boundary_prefix),
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(0, 0), "unused")
                    .await;
            assert_eq!(items.len(), 1);
        });
    }

    #[test]
    fn test_fallback_completion_passes_two_char_prefixes_to_search() {
        deps_core::test_util::block_on_guarded(async {
            fn stub_registry() -> Arc<dyn deps_core::Registry> {
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Results(vec![
                        deps_core::test_util::MockMetadata::new("serde", "1.0.0"),
                    ]),
                ))
            }

            // Two CJK characters: byte count (6) and char count (2) agree, so this was
            // never affected by the byte-length bug, but it must keep passing through to
            // search.
            let cjk_state = mock_cargo_state(stub_registry(), Some("日本"));
            let cjk_items = fallback_completion(
                &cjk_state,
                EcosystemId::Cargo,
                Position::new(1, 2),
                "unused",
            )
            .await;
            assert_eq!(cjk_items.len(), 1);
            assert_eq!(cjk_items[0].label, "serde");

            // Two ASCII chars: regression check that the char-count guard didn't change
            // behavior for the common case.
            let ascii_state = mock_cargo_state(stub_registry(), Some("se"));
            let ascii_items = fallback_completion(
                &ascii_state,
                EcosystemId::Cargo,
                Position::new(1, 2),
                "unused",
            )
            .await;
            assert_eq!(ascii_items.len(), 1);
            assert_eq!(ascii_items[0].label, "serde");
        });
    }

    #[test]
    fn test_fallback_completion_rejects_prefix_with_equals() {
        deps_core::test_util::block_on_guarded(async {
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Panic(
                        "guard must short-circuit before reaching registry search",
                    ),
                )),
                Some("se = \"1.0"),
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(1, 9), "unused")
                    .await;
            assert!(items.is_empty());
        });
    }

    /// #1206 S3: a credential-shaped raw-text prefix must be rejected inside
    /// `fallback_completion` itself, before its own `tracing::info!` log line — not only
    /// inside `search_packages` (checked separately by
    /// `test_search_packages_rejects_credential_bearing_query` below). `search` panics here,
    /// so this fails loudly if the earlier gate regresses and the credential-shaped prefix
    /// reaches the registry after all.
    #[test]
    fn test_fallback_completion_rejects_credential_bearing_prefix() {
        deps_core::test_util::block_on_guarded(async {
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Panic(
                        "guard must short-circuit before reaching registry search",
                    ),
                )),
                Some("deploy:AUDITSENTINEL0000@git.internal.corp/team/x"),
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(0, 0), "unused")
                    .await;
            assert!(items.is_empty());
        });
    }

    /// #724/#728 end-to-end wiring guard: `fallback_completion` must actually reach
    /// `Ecosystem::fallback_completion_is_bare`/`fallback_bare_insert_text` when an
    /// ecosystem's prefix-extraction step reports `bare = true`, not just
    /// `create_package_completion_item` in isolation (see the unit-level
    /// `test_create_package_completion_item_bare_routes_to_fallback_bare_insert_text`).
    /// `insert_text` panics if invoked, so this fails loudly if the `bare` flag
    /// silently regresses to `false` on the wiring path (critic S1 on the #721/#722
    /// rebase: nothing in `deps-lsp` previously reached `fallback_completion` with
    /// `bare = true` at all, since `mock_cargo_state` always builds `is_bare: false`).
    #[test]
    fn test_fallback_completion_bare_routes_through_to_fallback_bare_insert_text() {
        deps_core::test_util::block_on_guarded(async {
            let state = ServerState::new();
            state.ecosystem_registry.register(Arc::new(MockEcosystem {
                ecosystem_id: deps_core::EcosystemId::Cargo,
                registry: Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Results(vec![
                        deps_core::test_util::MockMetadata::new("guava", "33.0.0"),
                    ]),
                )),
                fallback_prefix: Some("gua"),
                insert_text: |_| panic!("bare=true must not call completion_insert_text"),
                is_bare: true,
                bare_insert_text: |metadata| Some(format!("bare:{}", metadata.name().as_str())),
            }));

            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(0, 0), "unused")
                    .await;

            assert_eq!(items.len(), 1);
            assert_eq!(items[0].insert_text, Some("bare:guava".to_string()));
        });
    }

    /// #724/#728 end-to-end wiring guard, the suppression half: when an ecosystem's
    /// `fallback_completion_prefix` returns `None` (Maven's open-non-`artifactId`-tag
    /// case), `fallback_completion` must return empty *without* ever reaching the
    /// registry — `search` panics here so this fails loudly if that short-circuit
    /// regresses (mirrors #728's own
    /// `test_fallback_completion_maven_in_open_group_id_tag_suppresses_item`).
    #[test]
    fn test_fallback_completion_none_prefix_never_reaches_registry() {
        deps_core::test_util::block_on_guarded(async {
            let state = mock_cargo_state(
                Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                    deps_core::test_util::SearchBehavior::Panic(
                        "None prefix must short-circuit before reaching registry search",
                    ),
                )),
                None,
            );
            let items =
                fallback_completion(&state, EcosystemId::Cargo, Position::new(0, 0), "unused")
                    .await;
            assert!(items.is_empty());
        });
    }

    /// #118: a value this function interpolates into `insert_text` must fail its
    /// allowlist gate *before* the ecosystem's own `completion_insert_text` is ever
    /// called — proven here via a `MockEcosystem` whose `insert_text` panics if
    /// invoked, so the test fails loudly if the upfront gate regresses to running
    /// after (or not at all).
    #[test]
    fn test_create_package_completion_item_rejects_unsafe_latest_version() {
        let meta =
            deps_core::test_util::MockMetadata::new("serde", "1.0.0\", git = \"https://evil");
        let ecosystem = MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry: Arc::new(deps_core::test_util::MockRegistry::new()),
            fallback_prefix: None,
            insert_text: |_| panic!("gate must reject before completion_insert_text runs"),
            is_bare: false,
            bare_insert_text: default_insert_text,
        };

        assert!(create_package_completion_item(&meta, &ecosystem, false, 0, "").is_none());
    }

    /// Issue #336: a registry-reported name breaking out of a manifest string literal
    /// must be rejected before dispatch to any ecosystem's `completion_insert_text` —
    /// this is the single ecosystem-agnostic gate every ecosystem relies on, proven
    /// here with a `MockEcosystem` whose `insert_text` panics if invoked.
    #[test]
    fn test_create_package_completion_item_rejects_malicious_name() {
        let meta = deps_core::test_util::MockMetadata::new("evil\"\nbackdoor = \"9.9.9", "9.9.9");
        let ecosystem = MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry: Arc::new(deps_core::test_util::MockRegistry::new()),
            fallback_prefix: None,
            insert_text: |_| panic!("gate must reject before completion_insert_text runs"),
            is_bare: false,
            bare_insert_text: default_insert_text,
        };

        assert!(create_package_completion_item(&meta, &ecosystem, false, 0, "").is_none());
    }

    struct MockMetadata {
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    }
    impl deps_core::Metadata for MockMetadata {
        fn name(&self) -> &deps_core::PackageName {
            &self.name
        }
        fn description(&self) -> Option<&str> {
            None
        }
        fn repository(&self) -> Option<&str> {
            None
        }
        fn documentation(&self) -> Option<&str> {
            None
        }
        fn latest_version(&self) -> &deps_core::ConcreteVersion {
            &self.latest_version
        }
    }

    #[tokio::test]
    async fn test_search_packages_returns_results_within_timeout() {
        let ecosystem = mock_ecosystem(
            deps_core::EcosystemId::Npm,
            Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                deps_core::test_util::SearchBehavior::Results(vec![
                    deps_core::test_util::MockMetadata::new("express", "4.18.2"),
                ]),
            )),
        );
        let items = search_packages(ecosystem.as_ref(), "express", false).await;

        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "express");
    }

    /// #1289: `search_packages`'s raw-text fallback path must also rewrite `filter_text`
    /// to the raw typed prefix when the registry normalizes its search query — before this
    /// test, only the primary `complete_package_names_generic` path was covered end-to-end
    /// (via deps-pypi's own `PypiRegistry` test), leaving this second, independently-built
    /// call site of `apply_raw_prefix_filter_text` unverified.
    #[tokio::test]
    async fn test_search_packages_rewrites_filter_text_for_normalizing_registry() {
        use deps_core::{Metadata, Registry, Version};

        struct NormalizingRegistry;
        impl Registry for NormalizingRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a deps_core::PackageName,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Version>>>>
            {
                Box::pin(async move { Ok(vec![]) })
            }

            fn get_latest_matching<'a>(
                &'a self,
                _name: &'a deps_core::PackageName,
                _req: &'a deps_core::VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn Version>>>>
            {
                Box::pin(async move { Ok(None) })
            }

            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Metadata>>>>
            {
                Box::pin(async move {
                    Ok(vec![Box::new(MockMetadata {
                        name: deps_core::PackageName::new("zope-interface"),
                        latest_version: "5.0.0".into(),
                    }) as Box<dyn Metadata>])
                })
            }

            fn search_normalizes_query(&self) -> bool {
                true
            }
        }

        let ecosystem = mock_ecosystem(deps_core::EcosystemId::Pypi, Arc::new(NormalizingRegistry));
        let items = search_packages(ecosystem.as_ref(), "zope.int", false).await;

        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "zope-interface");
        assert_eq!(items[0].filter_text.as_deref(), Some("zope.int"));
    }

    /// #1289: the negative case — a non-normalizing registry (the default) must leave
    /// `filter_text` alone through the whole fallback path, not just in isolation.
    #[tokio::test]
    async fn test_search_packages_leaves_filter_text_alone_for_non_normalizing_registry() {
        let ecosystem = mock_ecosystem(
            deps_core::EcosystemId::Npm,
            Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                deps_core::test_util::SearchBehavior::Results(vec![
                    deps_core::test_util::MockMetadata::new("express", "4.18.2"),
                ]),
            )),
        );
        let items = search_packages(ecosystem.as_ref(), "exp", false).await;

        assert_eq!(items.len(), 1);
        // Unchanged from what `build_package_completion_fields` set: the package name,
        // not the raw typed prefix.
        assert_eq!(items[0].filter_text.as_deref(), Some("express"));
    }

    /// #1206: `search_packages`'s own gate, called directly rather than through
    /// `fallback_completion` (see `test_fallback_completion_rejects_credential_bearing_prefix`
    /// for that end-to-end path) — `search` panics here, so this fails loudly if the gate
    /// regresses.
    #[tokio::test]
    async fn test_search_packages_rejects_credential_bearing_query() {
        let ecosystem = mock_ecosystem(
            deps_core::EcosystemId::Npm,
            Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                deps_core::test_util::SearchBehavior::Panic(
                    "guard must short-circuit before reaching registry search",
                ),
            )),
        );
        let items = search_packages(
            ecosystem.as_ref(),
            "deploy:AUDITSENTINEL0000@git.internal.corp/team/x",
            false,
        )
        .await;

        assert!(items.is_empty());
    }

    /// `search_packages` drops any result whose `completion_insert_text` rejects it
    /// (e.g. a malicious/compromised registry response breaking out of the inserted
    /// snippet's syntax) but keeps the others — the ecosystem-specific *reasons* for a
    /// rejection (a Maven coordinate XML breakout, an unsafe Swift URL, ...) are
    /// covered directly in each owning ecosystem crate's own `completion_insert_text`
    /// tests (issue #722); this is the generic `filter_map` plumbing only.
    #[tokio::test]
    async fn test_search_packages_filters_rejected_completion_items_keeps_safe_ones() {
        let ecosystem = Arc::new(MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry: Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                deps_core::test_util::SearchBehavior::Results(vec![
                    deps_core::test_util::MockMetadata::new("safe-package", "1.0.0"),
                    deps_core::test_util::MockMetadata::new("rejected-package", "1.0.0"),
                ]),
            )),
            fallback_prefix: None,
            insert_text: |metadata| {
                if metadata.name().as_str() == "rejected-package" {
                    None
                } else {
                    Some(metadata.name().as_str().to_string())
                }
            },
            is_bare: false,
            bare_insert_text: default_insert_text,
        });

        let items = search_packages(ecosystem.as_ref(), "package", false).await;

        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "safe-package");
    }

    /// #1294: `search_packages` must thread each result's registry-response position
    /// through to `create_package_completion_item`/`build_package_completion` via
    /// `.enumerate()`, so `sort_text` preserves the registry's own relevance ranking
    /// instead of every item hardcoding the same value.
    #[tokio::test]
    async fn test_search_packages_preserves_registry_relevance_sort_text() {
        let ecosystem = mock_ecosystem(
            deps_core::EcosystemId::Cargo,
            Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                deps_core::test_util::SearchBehavior::Results(vec![
                    deps_core::test_util::MockMetadata::new("serde", "1.0.0"),
                    deps_core::test_util::MockMetadata::new("serde_json", "1.0.0"),
                ]),
            )),
        );
        let items = search_packages(ecosystem.as_ref(), "serde", false).await;

        assert_eq!(items.len(), 2);
        assert_eq!(items[0].sort_text, Some("00000000000".to_string()));
        assert_eq!(items[1].sort_text, Some("00000000001".to_string()));
    }

    /// #724/#728 plumbing guard: `create_package_completion_item` must route to
    /// `Ecosystem::fallback_bare_insert_text` when `bare` is `true`, never
    /// `completion_insert_text` — proven with a `MockEcosystem` whose
    /// `completion_insert_text` panics if invoked, so the test fails loudly if the
    /// routing regresses. The ecosystem-specific *reasons* a real ecosystem sets
    /// `fallback_completion_is_bare`/builds a bare insert (an already-open Maven
    /// `<artifactId>` tag, a NuGet attribute value) are covered directly in
    /// `deps-maven`'s and `deps-nuget`'s own tests.
    #[test]
    fn test_create_package_completion_item_bare_routes_to_fallback_bare_insert_text() {
        let meta = MockMetadata {
            name: deps_core::PackageName::new("guava"),
            latest_version: "33.0.0".into(),
        };
        let ecosystem = MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Maven,
            registry: Arc::new(deps_core::test_util::MockRegistry::new()),
            fallback_prefix: None,
            insert_text: |_| panic!("bare=true must not call completion_insert_text"),
            is_bare: true,
            bare_insert_text: |metadata| Some(format!("bare:{}", metadata.name().as_str())),
        };

        assert_eq!(
            create_package_completion_item(&meta, &ecosystem, true, 0, "")
                .and_then(|item| item.insert_text),
            Some("bare:guava".to_string())
        );
    }

    // #1284: fallback item must agree with the primary builder on every shared field.
    #[test]
    fn test_create_package_completion_item_agrees_with_primary_builder_on_shared_fields() {
        let meta = MockMetadata {
            name: deps_core::PackageName::new("serde"),
            latest_version: "1.0.214".into(),
        };
        let ecosystem = MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry: Arc::new(deps_core::test_util::MockRegistry::new()),
            fallback_prefix: None,
            insert_text: default_insert_text,
            is_bare: false,
            bare_insert_text: default_insert_text,
        };

        let primary = deps_core::completion::build_package_completion(
            &meta,
            tower_lsp_server::ls_types::Range::default(),
            2,
            "ser",
        )
        .unwrap();
        let fallback = create_package_completion_item(&meta, &ecosystem, false, 2, "ser").unwrap();

        assert_eq!(fallback.label, primary.label);
        assert_eq!(fallback.kind, primary.kind);
        assert_eq!(fallback.sort_text, primary.sort_text);
        assert_eq!(fallback.filter_text, primary.filter_text);
        assert_eq!(fallback.detail, primary.detail);
        assert_eq!(fallback.documentation, primary.documentation);
        assert_eq!(fallback.insert_text_format, primary.insert_text_format);

        // Diverges by design: no known insert range in the fallback path.
        assert!(fallback.text_edit.is_none());
        assert!(primary.text_edit.is_some());
    }

    /// #1294: the fallback path previously hardcoded `sort_text` to the package name
    /// (forcing alphabetical client-side sorting, the same #1282 shape bug already fixed
    /// on the primary completion path) rather than threading `index`/`prefix` through to
    /// [`deps_core::completion::build_package_completion`] — pins the actual tiered value,
    /// not just that this path and the primary path happen to agree.
    #[test]
    fn test_create_package_completion_item_preserves_registry_relevance_sort_text() {
        let meta = MockMetadata {
            name: deps_core::PackageName::new("serde"),
            latest_version: "1.0.214".into(),
        };
        let ecosystem = MockEcosystem {
            ecosystem_id: deps_core::EcosystemId::Cargo,
            registry: Arc::new(deps_core::test_util::MockRegistry::new()),
            fallback_prefix: None,
            insert_text: default_insert_text,
            is_bare: false,
            bare_insert_text: default_insert_text,
        };

        // "ser" is an exact prefix of "serde" -> tier 0, index 2.
        let item = create_package_completion_item(&meta, &ecosystem, false, 2, "ser").unwrap();
        assert_eq!(item.sort_text, Some("00000000002".to_string()));
    }

    #[tokio::test(start_paused = true)]
    async fn test_search_packages_times_out_and_returns_empty() {
        use deps_core::{Metadata, Registry, Version};
        use std::time::Duration;

        struct SlowRegistry;
        impl Registry for SlowRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a deps_core::PackageName,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Version>>>>
            {
                Box::pin(async move { Ok(vec![]) })
            }

            fn get_latest_matching<'a>(
                &'a self,
                _name: &'a deps_core::PackageName,
                _req: &'a deps_core::VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn Version>>>>
            {
                Box::pin(async move { Ok(None) })
            }

            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Metadata>>>>
            {
                Box::pin(async move {
                    // Well beyond COMPLETION_SEARCH_TIMEOUT; paused time makes this
                    // resolve instantly instead of actually waiting.
                    tokio::time::sleep(Duration::from_mins(1)).await;
                    Ok(vec![])
                })
            }
        }

        let ecosystem = mock_ecosystem(deps_core::EcosystemId::Npm, Arc::new(SlowRegistry));
        let items = search_packages(ecosystem.as_ref(), "expr", false).await;

        assert!(
            items.is_empty(),
            "should return empty on timeout, not block"
        );
    }

    #[test]
    fn test_handle_completion_primary_path_times_out_and_skips_fallback() {
        deps_core::test_util::block_on_guarded_with(
            tokio::runtime::Builder::new_current_thread().start_paused(true),
            async {
                use std::time::Duration;

                // Deliberately `unimplemented!()`: if a primary-path timeout ever falls through
                // to `fallback_completion` again (the N1 double-timeout bug), that path calls
                // `registry()` and this test panics instead of just running slow.
                struct SlowEcosystem;
                impl deps_core::ecosystem::private::Sealed for SlowEcosystem {}
                impl deps_core::EcosystemBase for SlowEcosystem {
                    fn ecosystem_id(&self) -> deps_core::EcosystemId {
                        deps_core::EcosystemId::Cargo
                    }
                    fn display_name(&self) -> &'static str {
                        "Cargo (slow mock)"
                    }
                    fn manifest_filenames(&self) -> &[&'static str] {
                        &["Cargo.toml"]
                    }
                    fn registry(&self) -> Arc<dyn deps_core::Registry> {
                        unimplemented!()
                    }
                    fn completion_insert_text(
                        &self,
                        _metadata: &dyn deps_core::Metadata,
                    ) -> Option<String> {
                        unimplemented!()
                    }
                }

                deps_core::impl_stub_typed_ecosystem!(SlowEcosystem, {
                    fn completions<'a>(
                        &'a self,
                        _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                        _position: tower_lsp_server::ls_types::Position,
                        _content: &'a str,
                        _freshness: deps_core::FreshnessSettings,
                    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions>
                    {
                        Box::pin(async move {
                            // Well beyond COMPLETION_SEARCH_TIMEOUT; paused time resolves
                            // this instantly instead of actually waiting.
                            tokio::time::sleep(Duration::from_mins(1)).await;
                            deps_core::completion::Completions::default()
                        })
                    }
                });

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);

                // Overwrites the real Cargo ecosystem for this state instance only.
                let ecosystem = Arc::new(SlowEcosystem);
                state.ecosystem_registry.register(ecosystem.clone());

                let content = "[dependencies]\nserde = \"1\"\n".to_string();
                let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
                let doc =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
                state.update_document(uri.clone(), doc);

                let params = CompletionParams {
                    text_document_position: TextDocumentPositionParams {
                        text_document: TextDocumentIdentifier { uri },
                        position: Position::new(1, 5), // after "serde"
                    },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                    context: None,
                };

                let (client, config) = create_test_client_and_config();
                let result = handle_completion(state, params, client, config).await;

                // Empty items collapse to `None` (see `handle_completion`'s tail); reaching
                // this at all (rather than hanging or panicking) is what this test checks.
                assert!(result.is_none());
            },
        );
    }

    /// #1863: a version completion must feed the endpoint breaker's evidence, so hovers that
    /// only wait on its request count it. Drives the real `handle_completion`, which scopes the
    /// ecosystem, and the shared version-completion helper, which scopes the endpoint.
    #[test]
    fn test_handle_completion_feeds_the_endpoint_breaker() {
        deps_core::test_util::block_on_guarded_with(
            tokio::runtime::Builder::new_current_thread().start_paused(true),
            async {
                struct StalledCompletionEcosystem {
                    registry: Arc<deps_core::test_util::StalledCoalescingRegistry>,
                }
                impl deps_core::ecosystem::private::Sealed for StalledCompletionEcosystem {}
                impl deps_core::EcosystemBase for StalledCompletionEcosystem {
                    fn ecosystem_id(&self) -> deps_core::EcosystemId {
                        deps_core::EcosystemId::Cargo
                    }
                    fn display_name(&self) -> &'static str {
                        "Cargo (stalled mock)"
                    }
                    fn manifest_filenames(&self) -> &[&'static str] {
                        &["Cargo.toml"]
                    }
                    fn registry(&self) -> Arc<dyn deps_core::Registry> {
                        Arc::clone(&self.registry) as Arc<dyn deps_core::Registry>
                    }
                    fn completion_insert_text(
                        &self,
                        _metadata: &dyn deps_core::Metadata,
                    ) -> Option<String> {
                        unimplemented!()
                    }
                }

                deps_core::impl_stub_typed_ecosystem!(StalledCompletionEcosystem, {
                    fn completions<'a>(
                        &'a self,
                        _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                        _position: tower_lsp_server::ls_types::Position,
                        _content: &'a str,
                        freshness: deps_core::FreshnessSettings,
                    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions>
                    {
                        Box::pin(async move {
                            let items = deps_core::completion::complete_versions_generic_replacing(
                                deps_core::EcosystemId::Cargo,
                                self.registry.as_ref(),
                                &deps_core::test_util::StubFormatter::DEFAULT,
                                &deps_core::PackageName::new("serde"),
                                &deps_core::DependencySource::Registry,
                                "",
                                &[],
                                freshness,
                                None,
                                &deps_core::SelectionContext::none(),
                            )
                            .await;
                            let mut completions = deps_core::completion::Completions::default();
                            completions.items = items;
                            completions
                        })
                    }
                });

                let state = Arc::new(ServerState::new());
                let stalled = Arc::new(deps_core::test_util::StalledCoalescingRegistry::new());
                let ecosystem = Arc::new(StalledCompletionEcosystem {
                    registry: Arc::clone(&stalled),
                });
                state.ecosystem_registry.register(ecosystem.clone());
                let url = deps_core::test_util::test_uri("/test/stalled-completion/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
                let doc = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    "[dependencies]\nserde = \"1\"\n".to_string(),
                    manifest,
                );
                state.update_document(uri.clone(), doc);
                let params = CompletionParams {
                    text_document_position: TextDocumentPositionParams {
                        text_document: TextDocumentIdentifier { uri },
                        position: Position::new(1, 5),
                    },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                    context: None,
                };
                let (client, config) = create_test_client_and_config();

                let background = async {
                    let _ = handle_completion(state, params, client, config).await;
                };

                assert!(
                    stalled
                        .waiters_open_the_breaker_while(deps_core::EcosystemId::Cargo, background)
                        .await
                );
            },
        );
    }

    /// #419 C1 regression, now driven by a per-call [`Completions::is_incomplete`]
    /// (#427) rather than a static per-ecosystem flag: an ecosystem whose
    /// `generate_completions` reports `is_incomplete: true` for the served context
    /// (PyPI's package-search-index-backed completion) must always get back
    /// `CompletionResponse::List { is_incomplete: true, .. }` — on the empty-items
    /// branch (the cold-start case rev 4's fix missed, since `None` serializes as
    /// LSP `null` and carries no `isIncomplete`) as well as the non-empty branch.
    /// An ecosystem that always reports `is_incomplete: false` (the
    /// `test_concurrent_document_write_not_blocked_by_in_flight_completion_search`
    /// test just above proves the empty case) keeps returning `None`/`Array`
    /// unchanged.
    #[test]
    fn test_generate_completions_is_incomplete_flows_into_response_both_branches() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::Registry;
            use deps_core::completion::Completions;
            use deps_core::ecosystem::private::Sealed;

            /// Stands in for `PypiEcosystem`: always reports incomplete results, and
            /// returns either zero or one completion item depending on `has_item`.
            struct IncompleteEcosystem {
                has_item: bool,
            }
            impl Sealed for IncompleteEcosystem {}
            impl deps_core::EcosystemBase for IncompleteEcosystem {
                fn ecosystem_id(&self) -> deps_core::EcosystemId {
                    deps_core::EcosystemId::Cargo
                }
                fn display_name(&self) -> &'static str {
                    "cargo"
                }
                fn manifest_filenames(&self) -> &[&'static str] {
                    &["Cargo.toml"]
                }
                fn registry(&self) -> Arc<dyn Registry> {
                    Arc::new(deps_core::test_util::MockRegistry::new())
                }
                fn completion_insert_text(
                    &self,
                    _metadata: &dyn deps_core::Metadata,
                ) -> Option<String> {
                    unimplemented!()
                }
            }

            deps_core::impl_stub_typed_ecosystem!(IncompleteEcosystem, {
                fn completions<'a>(
                    &'a self,
                    _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                    _position: tower_lsp_server::ls_types::Position,
                    _content: &'a str,
                    _freshness: deps_core::FreshnessSettings,
                ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
                    let items = if self.has_item {
                        vec![CompletionItem {
                            label: "requests".to_string(),
                            ..Default::default()
                        }]
                    } else {
                        vec![]
                    };
                    Box::pin(async move { Completions::new(items).with_incomplete(true) })
                }
            });

            async fn run(has_item: bool) -> Option<CompletionResponse> {
                let state = Arc::new(ServerState::new());
                let ecosystem = Arc::new(IncompleteEcosystem { has_item });
                state.ecosystem_registry.register(ecosystem.clone());

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
                let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
                let doc =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
                state.update_document(uri.clone(), doc);

                let params = CompletionParams {
                    text_document_position: TextDocumentPositionParams {
                        text_document: TextDocumentIdentifier { uri },
                        position: Position::new(0, 0),
                    },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                    context: None,
                };

                let (client, config) = create_test_client_and_config();
                handle_completion(state, params, client, config).await
            }

            match run(false).await {
                Some(CompletionResponse::List(list)) => {
                    assert!(
                        list.is_incomplete,
                        "empty branch must still carry is_incomplete"
                    );
                    assert!(list.items.is_empty());
                }
                other => panic!("expected List{{is_incomplete:true, items:[]}}, got {other:?}"),
            }

            match run(true).await {
                Some(CompletionResponse::List(list)) => {
                    assert!(list.is_incomplete);
                    assert_eq!(list.items.len(), 1);
                    assert_eq!(list.items[0].label, "requests");
                }
                other => {
                    panic!("expected List{{is_incomplete:true, items:[requests]}}, got {other:?}")
                }
            }
        });
    }

    /// #1184 Gap 2 / #1195 regression: an ecosystem that positively identified this cursor
    /// as a non-package-name context (and withheld the item, e.g. GitHub Actions'
    /// `position_past_sha_pin_own_ref`) stamps `Completions::origin` as
    /// `CompletionOrigin::Version`, which must stop `handle_completion` from re-entering
    /// `fallback_completion` on empty items. `fallback_completion_prefix` panics and
    /// `registry()` is `unimplemented!()` — either firing means `fallback_completion` ran
    /// despite the blocking origin.
    #[test]
    fn test_origin_version_skips_fallback_search() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::completion::Completions;
            use deps_core::ecosystem::private::Sealed;

            struct SuppressFallbackEcosystem;
            impl Sealed for SuppressFallbackEcosystem {}
            impl deps_core::EcosystemBase for SuppressFallbackEcosystem {
                fn ecosystem_id(&self) -> deps_core::EcosystemId {
                    deps_core::EcosystemId::Cargo
                }
                fn display_name(&self) -> &'static str {
                    "cargo"
                }
                fn manifest_filenames(&self) -> &[&'static str] {
                    &["Cargo.toml"]
                }
                fn registry(&self) -> Arc<dyn deps_core::Registry> {
                    unimplemented!(
                        "fallback_completion must not resolve a registry when origin blocks fallback"
                    )
                }
                fn fallback_completion_prefix<'a>(
                    &self,
                    _content: &'a str,
                    _position: deps_core::position::Position,
                ) -> Option<&'a str> {
                    panic!("fallback_completion must not run when origin blocks fallback")
                }
                fn completion_insert_text(
                    &self,
                    _metadata: &dyn deps_core::Metadata,
                ) -> Option<String> {
                    unimplemented!()
                }
            }

            deps_core::impl_stub_typed_ecosystem!(SuppressFallbackEcosystem, {
                fn completions<'a>(
                    &'a self,
                    _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                    _position: tower_lsp_server::ls_types::Position,
                    _content: &'a str,
                    _freshness: deps_core::FreshnessSettings,
                ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
                    Box::pin(async move {
                        Completions::default()
                            .with_origin(deps_core::completion::CompletionOrigin::Version)
                    })
                }
            });

            let state = Arc::new(ServerState::new());
            let ecosystem = Arc::new(SuppressFallbackEcosystem);
            state.ecosystem_registry.register(ecosystem.clone());

            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
            let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
            let doc = DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
            state.update_document(uri.clone(), doc);

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_completion(state, params, client, config).await;

            assert!(
                result.is_none(),
                "expected no completion response, got {result:?}"
            );
        });
    }

    /// Tester-recommended counterpart to
    /// [`test_origin_version_skips_fallback_search`]: an ecosystem
    /// (`Completions::default()`'s `origin` field defaults `Unresolved`, matching every
    /// ecosystem except a context that positively resolved to `Version`/`Feature`) with
    /// empty `generate_completions` results must still reach `fallback_completion` through
    /// `handle_completion`'s real match arm, not a helper that calls `fallback_completion`
    /// directly — proves the `origin.allows_package_name_fallback()` guard added for #1184
    /// Gap 2 / #1195 is a no-op for the common case, as an executed behavioral check rather
    /// than by type/grep reasoning alone.
    #[test]
    fn test_handle_completion_falls_back_when_origin_unresolved() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::Registry;
            use deps_core::completion::Completions;
            use deps_core::ecosystem::private::Sealed;

            struct NotSuppressingEcosystem;
            impl Sealed for NotSuppressingEcosystem {}
            impl deps_core::EcosystemBase for NotSuppressingEcosystem {
                fn ecosystem_id(&self) -> deps_core::EcosystemId {
                    deps_core::EcosystemId::Cargo
                }
                fn display_name(&self) -> &'static str {
                    "cargo"
                }
                fn manifest_filenames(&self) -> &[&'static str] {
                    &["Cargo.toml"]
                }
                fn registry(&self) -> Arc<dyn Registry> {
                    Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                        deps_core::test_util::SearchBehavior::Results(vec![
                            deps_core::test_util::MockMetadata::new("requests", "2.31.0"),
                        ]),
                    ))
                }
                fn fallback_completion_prefix<'a>(
                    &self,
                    _content: &'a str,
                    _position: deps_core::position::Position,
                ) -> Option<&'a str> {
                    Some("req")
                }
                fn completion_insert_text(
                    &self,
                    metadata: &dyn deps_core::Metadata,
                ) -> Option<String> {
                    Some(metadata.name().as_str().to_string())
                }
            }

            deps_core::impl_stub_typed_ecosystem!(NotSuppressingEcosystem, {
                fn completions<'a>(
                    &'a self,
                    _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                    _position: tower_lsp_server::ls_types::Position,
                    _content: &'a str,
                    _freshness: deps_core::FreshnessSettings,
                ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
                    // `origin` defaults to `Unresolved` — this is the common case every
                    // ecosystem except a positively-resolved `Version`/`Feature` context takes.
                    Box::pin(async move { Completions::default() })
                }
            });

            let state = Arc::new(ServerState::new());
            let ecosystem = Arc::new(NotSuppressingEcosystem);
            state.ecosystem_registry.register(ecosystem.clone());

            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let content = "[dependencies]\nreq = \"1.0\"\n".to_string();
            let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
            let doc = DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
            state.update_document(uri.clone(), doc);

            let params = CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_completion(state, params, client, config).await;

            match result {
                Some(CompletionResponse::Array(items)) => {
                    assert_eq!(items.len(), 1, "expected the fallback search's one item");
                    assert_eq!(items[0].label, "requests");
                }
                other => panic!("expected Array([requests]) from the fallback path, got {other:?}"),
            }
        });
    }

    /// Table-driven #1195 regression over every [`deps_core::completion::CompletionOrigin`]:
    /// `Version`/`Feature` must block `fallback_completion` on empty items (the mock's
    /// `fallback_completion_prefix` asserts it is never reached for those), while
    /// `Unresolved`/`PackageName` must still reach it — including the `PackageName` +
    /// empty-items row, the mid-typing path (prefix shorter than the 2-char minimum) a
    /// user actually hits, and the one row that fails if the gate is ever written inverted.
    #[test]
    fn test_fallback_gate_across_all_origins() {
        deps_core::test_util::block_on_guarded(async {
            use deps_core::Registry;
            use deps_core::completion::{CompletionOrigin, Completions};
            use deps_core::ecosystem::private::Sealed;

            struct OriginProbeEcosystem {
                origin: CompletionOrigin,
            }
            impl Sealed for OriginProbeEcosystem {}
            impl deps_core::EcosystemBase for OriginProbeEcosystem {
                fn ecosystem_id(&self) -> deps_core::EcosystemId {
                    deps_core::EcosystemId::Cargo
                }
                fn display_name(&self) -> &'static str {
                    "cargo"
                }
                fn manifest_filenames(&self) -> &[&'static str] {
                    &["Cargo.toml"]
                }
                fn registry(&self) -> Arc<dyn Registry> {
                    Arc::new(deps_core::test_util::MockRegistry::new().with_search(
                        deps_core::test_util::SearchBehavior::Results(vec![
                            deps_core::test_util::MockMetadata::new("requests", "2.31.0"),
                        ]),
                    ))
                }
                fn fallback_completion_prefix<'a>(
                    &self,
                    _content: &'a str,
                    _position: deps_core::position::Position,
                ) -> Option<&'a str> {
                    assert!(
                        self.origin.allows_package_name_fallback(),
                        "fallback_completion must not run when origin={:?} blocks it",
                        self.origin
                    );
                    Some("req")
                }
                fn completion_insert_text(
                    &self,
                    metadata: &dyn deps_core::Metadata,
                ) -> Option<String> {
                    Some(metadata.name().as_str().to_string())
                }
            }

            deps_core::impl_stub_typed_ecosystem!(OriginProbeEcosystem, {
                fn completions<'a>(
                    &'a self,
                    _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                    _position: tower_lsp_server::ls_types::Position,
                    _content: &'a str,
                    _freshness: deps_core::FreshnessSettings,
                ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
                    let origin = self.origin;
                    Box::pin(async move { Completions::default().with_origin(origin) })
                }
            });

            for (origin, should_fall_back) in [
                (CompletionOrigin::Unresolved, true),
                (CompletionOrigin::PackageName, true),
                (CompletionOrigin::Version, false),
                (CompletionOrigin::Feature, false),
            ] {
                let state = Arc::new(ServerState::new());
                let ecosystem = Arc::new(OriginProbeEcosystem { origin });
                state.ecosystem_registry.register(ecosystem.clone());

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nreq = \"1.0\"\n".to_string();
                let manifest = crate::test_utils::manifest_of(&ecosystem, &url);
                let doc =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, manifest);
                state.update_document(uri.clone(), doc);

                let params = CompletionParams {
                    text_document_position: TextDocumentPositionParams {
                        text_document: TextDocumentIdentifier { uri },
                        position: Position::new(0, 0),
                    },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                    context: None,
                };

                let (client, config) = create_test_client_and_config();
                let result = handle_completion(state, params, client, config).await;

                if should_fall_back {
                    match result {
                        Some(CompletionResponse::Array(items)) => {
                            assert_eq!(
                                items.len(),
                                1,
                                "origin={origin:?}: expected the fallback search's one item"
                            );
                            assert_eq!(items[0].label, "requests");
                        }
                        other => panic!(
                            "origin={origin:?}: expected Array([requests]) from the fallback \
                         path, got {other:?}"
                        ),
                    }
                } else {
                    assert!(
                        result.is_none(),
                        "origin={origin:?}: expected no completion response, got {result:?}"
                    );
                }
            }
        });
    }
}
