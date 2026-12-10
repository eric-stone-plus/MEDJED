//! Immutable source identity captured by build.rs, never by the running host.

pub fn info() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "project": "causeway",
        "version": env!("CARGO_PKG_VERSION"),
        "gitCommit": env!("CAUSEWAY_GIT_COMMIT"),
        "gitBranch": env!("CAUSEWAY_GIT_BRANCH"),
        "gitDirty": env!("CAUSEWAY_GIT_DIRTY") == "true",
        "builtAt": env!("CAUSEWAY_BUILT_AT"),
    })
}
