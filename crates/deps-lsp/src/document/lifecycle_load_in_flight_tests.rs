//! #2306: a request that finds its document untracked while an open or another cold start holds
//! the reservation gets [`DocumentUnavailable::LoadInFlight`], not a load failure.
//!
//! Declared from `lifecycle.rs` as a child module.

use super::*;
use crate::test_utils::test_helpers::create_test_client_and_config;
use std::assert_matches;

fn untracked_uri() -> Uri {
    crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test/Cargo.toml"))
}

#[test]
fn load_document_reports_load_in_flight_while_a_did_open_holds_the_reservation() {
    deps_core::test_util::block_on_guarded(async {
        let state = Arc::new(ServerState::new());
        let uri = untracked_uri();
        let _open = state.reserve_open(&uri);
        let (client, config) = create_test_client_and_config();

        let result = load_document(&uri, Arc::clone(&state), client, config).await;

        assert_matches!(result, Err(DocumentUnavailable::LoadInFlight));
    });
}

#[test]
fn load_document_reports_load_in_flight_while_another_cold_start_holds_the_reservation() {
    deps_core::test_util::block_on_guarded(async {
        let state = Arc::new(ServerState::new());
        let uri = untracked_uri();
        let Some(_cold_start) = state.try_reserve_cold_start(&uri) else {
            panic!("a fresh state has no reservation to conflict with");
        };
        let (client, config) = create_test_client_and_config();

        let result = load_document(&uri, Arc::clone(&state), client, config).await;

        assert_matches!(result, Err(DocumentUnavailable::LoadInFlight));
    });
}
