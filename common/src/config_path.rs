//! Shared configuration-file path resolution across Praeco workspace binaries.
//!
//! Provides a unified, fail-closed lookup cascade used by both `praeco-rs` and
//! `praeco-relay-server` so CLI overrides, environment variables, local working
//! directory defaults, and Linux system fallbacks behave identically.

use std::path::{Path, PathBuf};

/// Errors returned when parsing CLI configuration path options.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigPathError {
    /// A configuration flag (`-c`, `--config`, or `--config=`) was supplied without a path value.
    #[error("Missing value for {flag}")]
    MissingFlagValue {
        /// The CLI flag that lacked a valid non-empty value.
        flag: String,
    },
}

/// Declarative specification describing how a binary resolves its TOML config file.
#[derive(Debug, Clone, Copy)]
pub struct ConfigPathSpec<'a> {
    /// Primary environment variable holding an explicit file path (e.g. `PRAECO_CONFIG`).
    pub specific_env_var: &'a str,
    /// Subdirectory inside `$CONFIG_DIR` (e.g. `"praeco"` or `"relay"`).
    pub config_dir_subdir: &'a str,
    /// Default filename in CWD or `$CONFIG_DIR/<subdir>/` (e.g. `"Config.toml"`).
    pub default_filename: &'a str,
    /// Ordered relative candidate paths checked inside `cwd` before the system fallback.
    pub local_candidates: &'a [&'a str],
    /// Linux system configuration path checked if no local candidate exists.
    pub system_fallback: &'a Path,
}

/// Resolves a configuration file path deterministically from `cli_args`, environment values,
/// `cwd`, and `spec.system_fallback` without mutating process globals.
///
/// Resolution priority:
/// 1. Explicit CLI `-c <PATH>`, `--config <PATH>`, `--config=<PATH>`, or positional `argv[1]`.
/// 2. `specific_env` (from `spec.specific_env_var`, trimmed and non-empty).
/// 3. `config_dir_env` (`CONFIG_DIR`): `<dir>/<subdir>/<default_filename>` if present,
///    falling back to `<dir>/<default_filename>` if present, otherwise `<dir>/<subdir>/<default_filename>`.
/// 4. First existing relative path in `spec.local_candidates` under `cwd`.
/// 5. `spec.system_fallback` if that file exists.
/// 6. `spec.default_filename` as the final fallback.
///
/// # Errors
///
/// Returns [`ConfigPathError::MissingFlagValue`] if `-c`, `--config`, or `--config=` is
/// passed without a valid non-empty value.
pub fn resolve_config_path_with(
    spec: &ConfigPathSpec<'_>,
    cli_args: &[String],
    specific_env: Option<&str>,
    config_dir_env: Option<&str>,
    cwd: &Path,
) -> Result<String, ConfigPathError> {
    let mut args = cli_args.iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == "-c" || arg == "--config" {
            let value = args
                .next()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or_else(|| ConfigPathError::MissingFlagValue { flag: arg.clone() })?;
            return Ok(value.to_string());
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return Err(ConfigPathError::MissingFlagValue {
                    flag: "--config=".to_string(),
                });
            }
            return Ok(trimmed.to_string());
        }
    }

    if let Some(first_positional) = cli_args
        .get(1)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
    {
        return Ok(first_positional.to_string());
    }

    if let Some(env_path) = specific_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(env_path.to_string());
    }

    if let Some(config_dir) = config_dir_env.map(str::trim).filter(|s| !s.is_empty()) {
        let dir = Path::new(config_dir);
        let nested = dir.join(spec.config_dir_subdir).join(spec.default_filename);
        if nested.is_file() {
            return Ok(nested.to_string_lossy().into_owned());
        }
        let flat = dir.join(spec.default_filename);
        if flat.is_file() {
            return Ok(flat.to_string_lossy().into_owned());
        }
        return Ok(nested.to_string_lossy().into_owned());
    }

    for candidate in spec.local_candidates {
        if cwd.join(candidate).is_file() {
            return Ok((*candidate).to_string());
        }
    }

    if spec.system_fallback.is_file() {
        return Ok(spec.system_fallback.to_string_lossy().into_owned());
    }

    Ok(spec.default_filename.to_string())
}

/// Resolves a configuration file path from the current process environment and CLI arguments
/// according to `spec`.
///
/// # Errors
///
/// Returns [`ConfigPathError::MissingFlagValue`] if `-c`, `--config`, or `--config=` is
/// passed without a valid non-empty value.
pub fn resolve_config_path(spec: &ConfigPathSpec<'_>) -> Result<String, ConfigPathError> {
    let cli_args: Vec<String> = std::env::args().collect();
    let specific_env = std::env::var(spec.specific_env_var).ok();
    let config_dir_env = std::env::var("CONFIG_DIR").ok();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    resolve_config_path_with(
        spec,
        &cli_args,
        specific_env.as_deref(),
        config_dir_env.as_deref(),
        &cwd,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_praeco_style_config_path_cascade() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cfg_dir = tmp.path().join("cfg");
        let nested_praeco = cfg_dir.join("praeco");
        let cwd_dir = tmp.path().join("cwd");
        let empty_cwd = tmp.path().join("empty_cwd");
        let sys_file = tmp.path().join("etc_praeco/Config.toml");
        let missing_sys = tmp.path().join("missing/Config.toml");

        std::fs::create_dir_all(&nested_praeco)?;
        std::fs::create_dir_all(&cwd_dir)?;
        std::fs::create_dir_all(&empty_cwd)?;
        if let Some(parent) = sys_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let nested_file = nested_praeco.join("Config.toml");
        std::fs::write(&nested_file, "")?;
        std::fs::write(cwd_dir.join("Config.toml"), "")?;
        std::fs::write(&sys_file, "")?;

        let spec = ConfigPathSpec {
            specific_env_var: "PRAECO_CONFIG",
            config_dir_subdir: "praeco",
            default_filename: "Config.toml",
            local_candidates: &["Config.toml"],
            system_fallback: &sys_file,
        };
        let cfg_dir_str = cfg_dir.to_string_lossy().to_string();

        // 1. CLI flags and positional argument
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into(), "--config".into(), "/custom/a.toml".into()],
                Some("/env/b.toml"),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            "/custom/a.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into(), "-c".into(), "/custom/short.toml".into()],
                Some("/env/b.toml"),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            "/custom/short.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into(), "--config=/custom/eq.toml".into()],
                Some("/env/b.toml"),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            "/custom/eq.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into(), "Config.dev.toml".into()],
                Some("/env/b.toml"),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            "Config.dev.toml"
        );

        // Missing or empty CLI flag value fails closed
        assert_eq!(
            resolve_config_path_with(&spec, &["praeco-rs".into(), "--config".into()], None, None, &cwd_dir),
            Err(ConfigPathError::MissingFlagValue {
                flag: "--config".to_string()
            })
        );
        assert_eq!(
            resolve_config_path_with(&spec, &["praeco-rs".into(), "--config=".into()], None, None, &cwd_dir),
            Err(ConfigPathError::MissingFlagValue {
                flag: "--config=".to_string()
            })
        );

        // 2. PRAECO_CONFIG env
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into()],
                Some(" /env/praeco.toml "),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            "/env/praeco.toml"
        );

        // 3. CONFIG_DIR nested praeco/Config.toml and flat fallback
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into()],
                Some("   "),
                Some(&cfg_dir_str),
                &cwd_dir,
            )?,
            nested_file.to_string_lossy()
        );

        let flat_cfg_dir = tmp.path().join("flat_cfg");
        std::fs::create_dir_all(&flat_cfg_dir)?;
        let flat_file = flat_cfg_dir.join("Config.toml");
        std::fs::write(&flat_file, "")?;
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["praeco-rs".into()],
                None,
                Some(&flat_cfg_dir.to_string_lossy()),
                &cwd_dir,
            )?,
            flat_file.to_string_lossy()
        );

        // 4. Local CWD Config.toml before system fallback
        assert_eq!(
            resolve_config_path_with(&spec, &["praeco-rs".into()], None, None, &cwd_dir)?,
            "Config.toml"
        );

        // 5. System fallback when CWD Config.toml does not exist
        assert_eq!(
            resolve_config_path_with(&spec, &["praeco-rs".into()], None, None, &empty_cwd)?,
            sys_file.to_string_lossy()
        );

        // 6. Final default when nothing exists
        let fallback_spec = ConfigPathSpec {
            system_fallback: &missing_sys,
            ..spec
        };
        assert_eq!(
            resolve_config_path_with(&fallback_spec, &["praeco-rs".into()], None, None, &empty_cwd)?,
            "Config.toml"
        );
        Ok(())
    }

    #[test]
    fn test_resolve_relay_style_config_path_cascade() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cfg_dir = tmp.path().join("cfg");
        let nested_relay = cfg_dir.join("relay");
        let cwd_root = tmp.path().join("cwd_root");
        let cwd_ws = tmp.path().join("cwd_ws");
        let empty_cwd = tmp.path().join("empty_cwd");
        let sys_file = tmp.path().join("etc_praeco/RelayConfig.toml");
        let missing_sys = tmp.path().join("missing/RelayConfig.toml");

        std::fs::create_dir_all(&nested_relay)?;
        std::fs::create_dir_all(&cwd_root)?;
        std::fs::create_dir_all(cwd_ws.join("relay-server"))?;
        std::fs::create_dir_all(&empty_cwd)?;
        if let Some(parent) = sys_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let nested_file = nested_relay.join("RelayConfig.toml");
        std::fs::write(&nested_file, "")?;
        std::fs::write(cwd_root.join("RelayConfig.toml"), "")?;
        std::fs::write(cwd_ws.join("relay-server/RelayConfig.toml"), "")?;
        std::fs::write(&sys_file, "")?;

        let spec = ConfigPathSpec {
            specific_env_var: "RELAY_CONFIG",
            config_dir_subdir: "relay",
            default_filename: "RelayConfig.toml",
            local_candidates: &["RelayConfig.toml", "relay-server/RelayConfig.toml"],
            system_fallback: &sys_file,
        };
        let cfg_dir_str = cfg_dir.to_string_lossy().to_string();

        // 1. CLI flags / positional + fail closed on -c without value
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["relay".into(), "-c".into(), "/custom/short.toml".into()],
                Some("/env/r.toml"),
                Some(&cfg_dir_str),
                &cwd_root,
            )?,
            "/custom/short.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["relay".into(), "./Tunnel.toml".into()],
                None,
                None,
                &cwd_root,
            )?,
            "./Tunnel.toml"
        );
        assert_eq!(
            resolve_config_path_with(&spec, &["relay".into(), "-c".into()], None, None, &cwd_root),
            Err(ConfigPathError::MissingFlagValue {
                flag: "-c".to_string()
            })
        );

        // 2 & 3. RELAY_CONFIG and CONFIG_DIR
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["relay".into()],
                Some(" /env/RelayConfig.toml "),
                Some(&cfg_dir_str),
                &cwd_root,
            )?,
            "/env/RelayConfig.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                &spec,
                &["relay".into()],
                None,
                Some(&cfg_dir_str),
                &cwd_root,
            )?,
            nested_file.to_string_lossy()
        );

        // 4. Local candidates (flat vs workspace subdir)
        assert_eq!(
            resolve_config_path_with(&spec, &["relay".into()], None, None, &cwd_root)?,
            "RelayConfig.toml"
        );
        assert_eq!(
            resolve_config_path_with(&spec, &["relay".into()], None, None, &cwd_ws)?,
            "relay-server/RelayConfig.toml"
        );

        // 5 & 6. System fallback vs final default
        assert_eq!(
            resolve_config_path_with(&spec, &["relay".into()], None, None, &empty_cwd)?,
            sys_file.to_string_lossy()
        );
        let fallback_spec = ConfigPathSpec {
            system_fallback: &missing_sys,
            ..spec
        };
        assert_eq!(
            resolve_config_path_with(&fallback_spec, &["relay".into()], None, None, &empty_cwd)?,
            "RelayConfig.toml"
        );
        Ok(())
    }
}
