//! `config.toml`: the few settings Heimdall reads.
//!
//! Strict on purpose: unknown fields and values that promise something not
//! implemented are errors, never silently ignored. Nothing here can make a
//! document more trusted, and `verify`/`audit`/`review` do not read this file at
//! all, so editing it cannot change a trust decision (it is therefore not part
//! of the signed manifest; a setting that could raise trust would have to be).

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const MAX_CONFIG_BYTES: usize = 16 * 1024;
/// Upper bound for `default_expiry_days` (ten years); larger is a typo.
pub const MAX_EXPIRY_DAYS: u64 = 3650;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    /// There is no telemetry; the only accepted value is `false`.
    pub telemetry: bool,
    /// `"advisory"` is the only mode that exists (RFC §9).
    pub mode: String,
    /// Used by `sign` when `--expires-in-days` is not given
    /// (`sign --no-expiry` overrides it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_expiry_days: Option<u64>,
    /// Whether `checks.jsonl` has the names of the files that stopped an agent.
    #[serde(default = "yes", skip_serializing_if = "Clone::clone")]
    pub log_file_names: bool,
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: 1,
            telemetry: false,
            mode: "advisory".into(),
            default_expiry_days: None,
            log_file_names: true,
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config("config.toml is too large".into()));
        }
        let config: Config =
            toml::from_str(text).map_err(|e| Error::Config(format!("config.toml: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(Error::Config(format!("config.toml: {m}")));
        if self.version != 1 {
            return bad(&format!("unsupported version {}", self.version));
        }
        if self.telemetry {
            return bad("`telemetry = true` is not supported: Heimdall has no telemetry");
        }
        match self.mode.as_str() {
            "advisory" => {}
            "enforced" => {
                return bad(
                    "`mode = \"enforced\"` is not available; see `heim approve --block`, and the managed settings in docs/REFERENCE.md",
                );
            }
            other => return bad(&format!("unknown mode `{other}` (expected \"advisory\")")),
        }
        if let Some(days) = self.default_expiry_days
            && !(1..=MAX_EXPIRY_DAYS).contains(&days)
        {
            return bad(&format!(
                "default_expiry_days must be between 1 and {MAX_EXPIRY_DAYS}"
            ));
        }
        Ok(())
    }

    pub fn to_text(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| Error::Config(e.to_string()))
    }
}
