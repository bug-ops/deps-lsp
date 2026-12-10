---
tags:
  - sdd
  - delta
created: 2026-12-10
status: implemented
issue:
  - 2545
  - 2549
  - 2553
---

# Delta: global npmrc discovery, static version-manager shim unwrapping, and ExpansionEnv consistency

## ADDED

- FR-018: global `.npmrc` discovery (`crates/deps-npm/src/config/global.rs`), including static,
  subprocess-free shim unwrapping (`Volta`, `mise`, `asdf`, `fnm`, `nvm` including nodeless installs,
  `n`, `Scoop`) and production-only OS prefix fallbacks (`UNIX_HOST_PREFIXES`, `%ProgramFiles%`, gated
  by `HostPrefixFallback`), bounded by `read_to_string_capped`, `MAX_SHIM_FILE_BYTES = 64 * 1024`,
  `MAX_ALIAS_HOPS = 16`, and single safe path-component validation; `$PATH`/shim/host-fallback files
  resolve at `ConfigTier::Project`.
- FR-019: consistent `ExpansionEnv` threading into `resolve_entry` and `user_tier_registries`
  (`crates/deps-npm/src/config.rs`) instead of mixing `process_env` lookups.

## MODIFIED

### Out of Scope / FR-002 / NFR-004

- Old: global npm config tier (`$PREFIX/etc/npmrc`) was out of scope.
- New: static, subprocess-free global config discovery is implemented (PR `#2555` issue `#2545`,
  extended by PR `#2558` issues `#2549` and `#2553`); only spawning `node`/`npm` subprocesses remains
  out of scope.
