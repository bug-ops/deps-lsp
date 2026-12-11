# Step 11: Add Tests

Create comprehensive tests co-located with each module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::test_util::test_uri;
    use std::assert_matches;

    #[test]
    fn test_parse_simple_dependencies() {
        let content = r#"..."#;
        let result = parse_{manifest}(content, &test_uri("/test/{manifest_file}")).unwrap();
        assert!(!result.dependencies.is_empty());
    }

    #[test]
    fn test_position_tracking() {
        let content = r#"..."#;
        let result = parse_{manifest}(content, &test_uri("/test/{manifest_file}")).unwrap();
        let dep = &result.dependencies[0];

        // Verify positions are correct
        assert!(dep.name_range.start.line > 0);
        assert!(dep.version_range.is_some());
    }

    #[tokio::test]
    async fn test_ecosystem_trait() {
        let cache = Arc::new(HttpCache::new());
        let ecosystem = {Ecosystem}Ecosystem::new(cache);

        assert_eq!(ecosystem.ecosystem_id().id(), "{ecosystem_id}");
        assert!(ecosystem.manifest_filenames().contains(&"{manifest_file}"));
        assert_matches!(ecosystem.lockfile_provider(), Some(_));
    }
}
```

## Assertions and Lint Suppressions

- **Use `std::assert_matches!`, never `assert!(matches!(..))`.** Import it with
  `use std::assert_matches;` (or call `std::assert_matches!`). CI rejects `assert!(matches!(..))`
  in unit tests, integration tests, doc examples, and production code because `assert_matches!`
  prints the unmatched value's `Debug` output on failure.
- **Use `#[expect(lint, reason = "...")]`, never `#[allow(...)]`.** Both `clippy::allow_attributes`
  and `allow_attributes_without_reason` are denied workspace-wide (and backed by a CI grep check), so
  any needed suppression must use `#[expect(..., reason = "...")]` on the narrowest item.

## Measuring Filesystem Probes

Do not use process-global snapshot guards (`snapshot_guard` / `block_on_guarded` were removed).
Use `deps_core::fs_probe`'s thread-isolated counters instead:

- **Synchronous code**: `let (result, counts) = deps_core::fs_probe::measure(|| ...);` returns a
  `ProbeCounts` (`stats`, `reads`, `listings`) for the current thread.
- **Async code and blocking-pool work**: `deps_core::test_util::block_on_probed(|probes| async move { ... })`
  runs an async test on a dedicated current-thread runtime whose blocking-pool threads all report
  into `probes` (`ProbeHandle`), so parallel tests never interfere with each other.

## Complexity guards

A test that proves a parser, scanner or redactor stays linear on adversarial input must not
assert an absolute wall-clock bound such as `elapsed < Duration::from_secs(2)`: the outcome then
depends on runner load, not on the algorithm. Use `deps_core::test_util::scaling::assert_scaling`
instead. It times the same operation at `full_units / 8` and at `full_units`, interleaved, and
fails only when the time ratio exceeds the limit of the `ExpectedGrowth` you pass (`Linear`,
`Linearithmic` for `n log n` with no fixed-cost part, or `Bounded` for a capped scan or cached
lookup).

```rust
let redacted = assert_scaling(
    "contiguous slash run",
    ExpectedGrowth::Linear,
    400_000,
    |len| format!("a@b{}y", "/".repeat(len)),
    |raw| redact_userinfo(raw),
);
assert_eq!(redacted, format!("***@b{}y", "/".repeat(400_000)));
```

- Build the input in `prepare(units)` (untimed) and keep the correctness assertions on the
  returned full-size result.
- Pick `full_units` so a quadratic regression takes well over 100 ms; a full-size run under that
  noise floor is never compared.
- Latency or timeout checks (a request must answer within N seconds) are not complexity guards
  and keep their own bounds.
