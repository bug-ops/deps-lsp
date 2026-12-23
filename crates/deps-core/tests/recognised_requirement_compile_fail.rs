//! `trybuild` compile-fail harness for #2506: the renderers of declared requirement text take a
//! `RecognisedRequirement`, which only deps-core creates.
//!
//! Same slow-cold-cache and stable/beta `.stderr` drift caveats as
//! `redacting_debug_compile_fail.rs`; regenerate with `TRYBUILD=overwrite`.

#[test]
#[ignore = "slow on cold cache: trybuild rebuilds deps-core's dependency graph in an isolated \
            sandbox (target/tests/trybuild/); run explicitly in CI like \
            redacting_debug_compile_fail"]
fn recognised_requirement_compile_fail() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/recognised_requirement_compile_fail/fixtures/*.rs");
}
