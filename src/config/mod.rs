/// Configuration system for narsil-mcp
///
/// This module provides a flexible configuration system that supports:
/// - YAML configuration files
/// - Multi-source config loading (default, user, project)
/// - Configuration validation
/// - Environment variable overrides
///
/// Configuration priority (highest to lowest):
/// 1. CLI flags (handled in main.rs)
/// 2. Environment variables (NARSIL_*)
/// 3. Project config (.narsil.yaml in repo root)
/// 4. User config (~/.config/narsil-mcp/config.yaml)
/// 5. Default config (built-in)
pub mod cli;
pub mod editor;
#[cfg(feature = "native")]
pub mod filter;
pub mod loader;
pub mod preset;
pub mod schema;
pub mod validation;
pub mod wizard;

// Re-export main types used by other modules and tests
pub use cli::{handle_config_command, handle_tools_command, ConfigCommand, ToolsCommand};
#[cfg(feature = "native")]
pub use filter::{ClientInfo, ToolFilter};
pub use loader::ConfigLoader;
pub use validation::validate_config;

// Schema types are available at narsil_mcp::config::schema::{CategoryConfig, ...}
// for programmatic configuration construction.

// Note: Preset is an internal implementation detail of the filter module and
// is not re-exported. External code should use preset strings in YAML configs.

/// Locate and create private application state inside the current OS user's data profile.
///
/// # Errors
/// Returns an error if the directory cannot be created or verified as private.
pub fn private_data_directory(component: &str) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::{ensure, Context};
    use std::path::{Component, Path, PathBuf};
    let mut parts = Path::new(component).components();
    ensure!(
        matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none(),
        "Expected an application data directory name"
    );
    let data_dir = if let Some(path) = std::env::var_os("NARSIL_DATA_HOME") {
        let path = PathBuf::from(path);
        ensure!(
            path.is_absolute(),
            "NARSIL_DATA_HOME must be an absolute directory"
        );
        path
    } else {
        directories::BaseDirs::new()
            .context("Cannot locate the user's data directory")?
            .data_local_dir()
            .to_owned()
    };
    let dir = data_dir.join("narsil-mcp").join(component);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::symlink_metadata(&dir)?.is_dir()
                && std::fs::metadata(&dir)?.permissions().mode() & 0o077 == 0,
            "Application data directory must be private: {}",
            dir.display()
        );
    }
    Ok(dir)
}
