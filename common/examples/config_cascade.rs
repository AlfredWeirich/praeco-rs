//! Deterministic configuration-file path resolution cascade (`config_path`).
//!
//! Run with:
//! `cargo run -p praeco-common --no-default-features --example config_cascade`

use std::path::Path;

use praeco_common::config_path::{ConfigPathSpec, resolve_config_path_with};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let spec = ConfigPathSpec {
        specific_env_var: "MYAPP_CONFIG",
        config_dir_subdir: "myapp",
        default_filename: "Config.toml",
        local_candidates: &["Config.toml", "config/Config.toml"],
        system_fallback: Path::new("/etc/myapp/Config.toml"),
    };

    // 1. Explicit CLI flag wins over env vars and local files
    let cli = vec![
        "myapp".to_string(),
        "--config".to_string(),
        "/srv/myapp/prod.toml".to_string(),
    ];
    let resolved_cli = resolve_config_path_with(
        &spec,
        &cli,
        Some("/env/ignored.toml"),
        Some("/etc/xdg"),
        Path::new("."),
    )?;
    println!("CLI override: {resolved_cli}");

    // 2. Specific environment variable wins when no CLI flag is passed
    let resolved_env = resolve_config_path_with(
        &spec,
        &["myapp".to_string()],
        Some("/etc/myapp/staging.toml"),
        Some("/etc/xdg"),
        Path::new("."),
    )?;
    println!("Env override: {resolved_env}");

    // 3. Final fallback when nothing else exists
    let resolved_default = resolve_config_path_with(
        &spec,
        &["myapp".to_string()],
        None,
        None,
        Path::new("/nonexistent"),
    )?;
    println!("Default fallback: {resolved_default}");

    Ok(())
}
