// Fixtures for rustdoc.yml. Never compiled.

// ruleid: rustdoc-example-resolves-secrets-first
//!     hs_utils::config::prepare_config(&mut root);
//!     hs_utils::config::apply_env_overrides(&mut root);

// ok: rustdoc-example-resolves-secrets-first
//!     hs_utils::config::apply_env_overrides(&mut root);
//!     hs_utils::config::prepare_config(&mut root);

fn a_test_may_call_them_in_either_order() {
    // ok: rustdoc-example-resolves-secrets-first
    prepare_config(&mut root);
    apply_env_overrides(&mut root);
}
