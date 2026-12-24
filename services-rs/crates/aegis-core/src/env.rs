//! Strict environment config parsing shared by all three daemons.
//! Error messages never echo secret values.

use std::collections::HashMap;

use crate::error::{CoreError, CoreResult};
use crate::http::validate_https_url;
use crate::math::WAD;
use crate::oracle::sources::{parse_decimal_to_wad, parse_positive_decimal_to_wad};
use serde_json::Value;

pub type EnvMap = HashMap<String, String>;

pub fn env_from_process() -> EnvMap {
    std::env::vars().collect()
}

fn has_forbidden_control(value: &str) -> bool {
    value.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
}

pub fn require_env(env: &EnvMap, name: &str, max_length: usize) -> CoreResult<String> {
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("");
    let value = raw.trim();
    if value.is_empty() {
        return Err(CoreError::Config(format!(
            "Missing required environment variable: {name}"
        )));
    }
    if value.len() > max_length {
        return Err(CoreError::Config(format!(
            "Environment variable {name} exceeds max length {max_length}"
        )));
    }
    if has_forbidden_control(value) {
        return Err(CoreError::Config(format!(
            "Environment variable {name} contains forbidden control characters"
        )));
    }
    Ok(value.to_string())
}

pub fn optional_env(env: &EnvMap, name: &str, fallback: &str) -> CoreResult<String> {
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("");
    if raw.trim().is_empty() {
        return Ok(fallback.to_string());
    }
    let value = raw.trim();
    if value.len() > 4096 {
        return Err(CoreError::Config(format!(
            "Environment variable {name} exceeds max length"
        )));
    }
    if has_forbidden_control(value) {
        return Err(CoreError::Config(format!(
            "Environment variable {name} contains forbidden control characters"
        )));
    }
    Ok(value.to_string())
}

pub fn parse_boolean_env(env: &EnvMap, name: &str, fallback: bool) -> CoreResult<bool> {
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(fallback);
    }
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(CoreError::Config(format!(
            "Environment variable {name} must be a boolean (true/false/1/0)"
        ))),
    }
}

pub fn parse_integer_env(
    env: &EnvMap,
    name: &str,
    fallback: i64,
    min: i64,
    max: i64,
) -> CoreResult<i64> {
    if fallback < min || fallback > max {
        return Err(CoreError::Config(format!("Invalid default for {name}")));
    }
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(fallback);
    }
    if raw.starts_with('+')
        || raw.is_empty()
        || !raw
            .chars()
            .enumerate()
            .all(|(i, c)| c.is_ascii_digit() || (i == 0 && c == '-'))
    {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be an integer"
        )));
    }
    let value: i64 = raw.parse().map_err(|_| {
        CoreError::Config(format!("Environment variable {name} must be an integer"))
    })?;
    if value < min || value > max {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be an integer in [{min}, {max}]"
        )));
    }
    Ok(value)
}

pub fn parse_u64_env(
    env: &EnvMap,
    name: &str,
    fallback: u64,
    min: u64,
    max: u64,
) -> CoreResult<u64> {
    if fallback < min || fallback > max {
        return Err(CoreError::Config(format!("Invalid default for {name}")));
    }
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(fallback);
    }
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be an integer"
        )));
    }
    let value: u64 = raw.parse().map_err(|_| {
        CoreError::Config(format!("Environment variable {name} must be an integer"))
    })?;
    if value < min || value > max {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be an integer in [{min}, {max}]"
        )));
    }
    Ok(value)
}

pub fn parse_non_negative_bigint_env(env: &EnvMap, name: &str, fallback: u128) -> CoreResult<u128> {
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(fallback);
    }
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be a non-negative integer"
        )));
    }
    raw.parse::<u128>().map_err(|_| {
        CoreError::Config(format!(
            "Environment variable {name} must be a non-negative integer"
        ))
    })
}

pub fn parse_url_env(
    env: &EnvMap,
    name: &str,
    fallback: Option<&str>,
    allow_http: bool,
) -> CoreResult<String> {
    let raw = env.get(name).map(|s| s.as_str()).unwrap_or("").trim();
    let value = if raw.is_empty() {
        fallback.ok_or_else(|| {
            CoreError::Config(format!("Missing required environment variable: {name}"))
        })?
    } else {
        raw
    };
    let url = validate_https_url(value, name, allow_http)?;
    Ok(url.as_str().trim_end_matches('/').to_string())
}

pub fn parse_wad_decimal_env(
    env: &EnvMap,
    name: &str,
    fallback: &str,
    allow_zero: bool,
) -> CoreResult<u128> {
    let raw = optional_env(env, name, fallback)?;
    let value = Value::String(raw);
    if allow_zero {
        parse_decimal_to_wad(&value, name)
    } else {
        parse_positive_decimal_to_wad(&value, name)
    }
}

pub fn parse_ton_to_nano_env(env: &EnvMap, name: &str, fallback: &str) -> CoreResult<u128> {
    let wad = parse_wad_decimal_env(env, name, fallback, true)?;
    if wad % 1_000_000_000 != 0 {
        return Err(CoreError::Config(format!(
            "Environment variable {name} has more than 9 decimal places"
        )));
    }
    Ok(wad / 1_000_000_000)
}

pub fn parse_host_env(env: &EnvMap, default_host: &str) -> CoreResult<String> {
    let host = optional_env(env, "HOST", default_host)?;
    if host.is_empty()
        || host.len() > 255
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-'))
    {
        return Err(CoreError::Config(
            "Environment variable HOST is invalid".to_string(),
        ));
    }
    Ok(host)
}

pub fn parse_port_env(env: &EnvMap, default_port: u16) -> CoreResult<u16> {
    let v = parse_u64_env(env, "PORT", default_port as u64, 1, 65535)?;
    Ok(v as u16)
}

pub fn validate_path_env(value: &str, name: &str) -> CoreResult<String> {
    let v = value.trim();
    if v.is_empty() || v.len() > 512 || has_forbidden_control(v) {
        return Err(CoreError::Config(format!("Invalid path for {name}")));
    }
    Ok(v.to_string())
}

pub fn parse_checkpoint_path_env(env: &EnvMap, default_path: &str) -> CoreResult<String> {
    let raw = optional_env(env, "CHECKPOINT_PATH", default_path)?;
    validate_path_env(&raw, "CHECKPOINT_PATH")
}

pub fn parse_healthcheck_path_env(env: &EnvMap) -> CoreResult<Option<String>> {
    let raw = env
        .get("HEALTHCHECK_PATH")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        Ok(None)
    } else {
        Ok(Some(validate_path_env(&raw, "HEALTHCHECK_PATH")?))
    }
}

pub fn parse_wad_value_env(env: &EnvMap, name: &str, fallback: &str) -> CoreResult<u128> {
    parse_wad_decimal_env(env, name, fallback, false)
}

/// Computes a ratio (`num / den`) as a percentage for telemetry display only
/// (never used for protocol math). Mirrors `math.tolk`'s WAD utilization cap
/// by clamping at 100.00% and rounds to the nearest value at `decimals`.
pub fn ratio_pct(num: u128, den: u128, decimals: u32) -> f64 {
    if den == 0 || num == 0 {
        return 0.0;
    }
    if num >= den {
        return 100.0;
    }
    let scale = 10u128.pow(decimals);
    let max_scaled = 100u128.saturating_mul(scale);
    let factor = 100u128.saturating_mul(scale);
    let scaled = match num.checked_mul(factor) {
        Some(numerator) => {
            let q = numerator / den;
            let r = numerator % den;
            let rounded = if r >= den - den / 2 {
                q.saturating_add(1)
            } else {
                q
            };
            rounded.min(max_scaled)
        }
        None => {
            let v = ((num as f64 / den as f64) * 100.0 * scale as f64).round()
                / scale as f64;
            return v.clamp(0.0, 100.0);
        }
    };
    let v = scaled as f64 / scale as f64;
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

/// WAD ratio helper used for telemetry conversions.
pub fn wad_to_f64(v: u128) -> f64 {
    v as f64 / WAD as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> EnvMap {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_integers_booleans_and_urls_strictly() {
        let e = env(&[
            ("PORT", "8080"),
            ("HOST", "0.0.0.0"),
            ("FLAG", "yes"),
            ("URL", "https://api.example.com/"),
            ("LOOP", "http://127.0.0.1:8545"),
            ("BAD_HTTP", "http://api.example.com"),
        ]);
        assert_eq!(parse_port_env(&e, 80).unwrap(), 8080);
        assert_eq!(parse_host_env(&e, "127.0.0.1").unwrap(), "0.0.0.0");
        assert!(parse_boolean_env(&e, "FLAG", false).unwrap());
        assert_eq!(
            parse_url_env(&e, "URL", None, true).unwrap(),
            "https://api.example.com"
        );
        assert_eq!(
            parse_url_env(&e, "LOOP", None, true).unwrap(),
            "http://127.0.0.1:8545"
        );
        assert!(parse_url_env(&e, "BAD_HTTP", None, true).is_err());
        assert!(parse_port_env(&env(&[("PORT", "70000")]), 80).is_err());
        assert!(parse_port_env(&env(&[("PORT", "abc")]), 80).is_err());
        assert!(parse_boolean_env(&env(&[("FLAG", "maybe")]), "FLAG", false).is_err());
        let bad = env(&[("X", "value\ninjected")]);
        assert!(optional_env(&bad, "X", "d").is_err());
    }

    #[test]
    fn parses_wad_and_ton_amounts_and_never_echoes_secret_values() {
        let e = env(&[
            ("MIN_MARGIN", "1.0"),
            ("GAS", "0.5"),
            ("BAD_GAS", "0.0000000001"),
        ]);
        assert_eq!(
            parse_wad_value_env(&e, "MIN_MARGIN", "1.0").unwrap(),
            1_000_000_000_000_000_000
        );
        assert_eq!(
            parse_ton_to_nano_env(&e, "GAS", "0.5").unwrap(),
            500_000_000
        );
        assert!(parse_ton_to_nano_env(&e, "BAD_GAS", "0.5").is_err());
        let secret_env = env(&[("TELEGRAM_BOT_TOKEN", "secret-token-value")]);
        // Missing required env error must only mention variable name.
        let err = require_env(&secret_env, "RPC_API_KEY", 512).unwrap_err();
        assert!(err.to_string().contains("RPC_API_KEY"));
        assert!(!err.to_string().contains("secret-token-value"));
    }

    #[test]
    fn ratio_pct_is_display_only_and_finite() {
        assert_eq!(ratio_pct(0, 0, 2), 0.0);
        assert_eq!(ratio_pct(1, 2, 2), 50.0);
        assert_eq!(ratio_pct(1, 3, 2), 33.33);
        assert_eq!(ratio_pct(2, 3, 2), 66.67);
        assert_eq!(ratio_pct(1, 8, 2), 12.5);
        assert_eq!(ratio_pct(200, 100, 2), 100.0);
        assert_eq!(ratio_pct(u128::MAX, 1, 2), 100.0);
        assert_eq!(ratio_pct(u128::MAX - 1, u128::MAX, 2), 100.0);
        assert!(ratio_pct(u128::MAX, 1, 2).is_finite());
    }
}
