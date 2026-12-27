Fixtures for docs.yml.

<!-- ruleid: doc-example-resolves-secrets-first -->
prepare_config(&mut root);      // a comment
apply_env_overrides(&mut root);

<!-- ok: doc-example-resolves-secrets-first -->
apply_env_overrides(&mut root);
prepare_config(&mut root);

<!-- ruleid: doc-example-ignores-a-broken-overlay -->
if let Ok(overlay) = serde_json::from_str::<Value>(&text) {

<!-- ok: doc-example-ignores-a-broken-overlay -->
let overlay: Value = serde_json::from_str(&text)?;
