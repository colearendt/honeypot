//! Configuration provider trait and implementations
//!
//! This module provides a trait-based configuration system that supports multiple sources:
//! - Environment variables (for local development)
//! - Cloudflare KV (for runtime config changes in production)
//! - In-memory config (for testing)
//!
//! # Example
//! ```
//! use honeypot::config::{ConfigProvider, EnvConfig};
//!
//! let config = EnvConfig::new();
//! let storage_backend = config.get("storage_backend").unwrap_or_else(|| "sqlite".to_string());
//! ```

use anyhow::Result;
use async_trait::async_trait;
use std::collections::HashMap;

/// Configuration provider trait
///
/// Implementations must be Send + Sync for use across async boundaries.
#[async_trait]
pub trait ConfigProvider: Send + Sync {
    /// Get a configuration value as a string
    ///
    /// # Arguments
    /// * `key` - The configuration key (dot notation for nested keys, e.g., "server.host")
    ///
    /// # Returns
    /// - `Some(value)` if the key exists
    /// - `None` if the key doesn't exist
    fn get(&self, key: &str) -> Option<String>;

    /// Get a boolean configuration value
    ///
    /// Returns `default` if the key doesn't exist or parsing fails.
    /// Accepts: "true", "1", "yes", "on" (case-insensitive) as true
    fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(value) => {
                let value = value.to_lowercase();
                matches!(value.as_str(), "true" | "1" | "yes" | "on")
            }
            None => default,
        }
    }

    /// Get an integer configuration value
    ///
    /// Returns `default` if the key doesn't exist or parsing fails.
    fn get_i64(&self, key: &str, default: i64) -> i64 {
        self.get(key)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Get a u16 configuration value (for ports)
    ///
    /// Returns `default` if the key doesn't exist or parsing fails.
    fn get_u16(&self, key: &str, default: u16) -> u16 {
        self.get(key)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Get a string configuration value with a default
    fn get_string(&self, key: &str, default: &str) -> String {
        self.get(key).unwrap_or_else(|| default.to_string())
    }

    /// Check if a feature flag is enabled
    fn is_enabled(&self, feature: &str) -> bool {
        self.get_bool(&format!("honeypot_{}_enabled", feature), true)
    }

    /// Get storage backend type
    fn storage_backend(&self) -> String {
        self.get_string("storage_backend", "sqlite")
    }

    /// Get storage path (for file-based storage)
    fn storage_path(&self) -> String {
        self.get_string("storage_path", "./data")
    }

    /// Get data retention days
    fn retention_days(&self) -> i64 {
        self.get_i64("retention_days", 30)
    }

    /// Get HTTP port
    fn http_port(&self) -> u16 {
        self.get_u16("http_port", 80)
    }

    /// Get HTTPS port
    fn https_port(&self) -> u16 {
        self.get_u16("https_port", 443)
    }

    /// Check if storage is enabled (master kill switch)
    fn storage_enabled(&self) -> bool {
        self.get_bool("storage_enabled", true)
    }

    /// Get webhook URL for alerts
    fn webhook_url(&self) -> Option<String> {
        self.get("webhook_url")
    }

    /// Get alert threshold (events per minute before alerting)
    fn alert_threshold(&self) -> i64 {
        self.get_i64("alert_threshold", 100)
    }
}

/// Environment variable configuration provider
///
/// Reads configuration from environment variables with the prefix `HONEYPOT_`.
/// Nested keys use double underscore: `HONEYPOT_SERVER__HOST`
pub struct EnvConfig {
    prefix: String,
}

impl EnvConfig {
    /// Create a new environment config provider with default prefix
    pub fn new() -> Self {
        Self {
            prefix: "HONEYPOT_".to_string(),
        }
    }

    /// Create with a custom prefix
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    /// Convert a config key to an environment variable name
    fn key_to_env(&self, key: &str) -> String {
        let key = key.replace('.', "__").replace('-', "_").to_uppercase();
        format!("{}{}", self.prefix, key)
    }
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ConfigProvider for EnvConfig {
    fn get(&self, key: &str) -> Option<String> {
        let env_key = self.key_to_env(key);
        std::env::var(&env_key).ok().or_else(|| {
            // Also try without the prefix for common keys
            if key.starts_with("honeypot_") {
                std::env::var(key.to_uppercase()).ok()
            } else {
                None
            }
        })
    }
}

/// In-memory configuration provider (for testing)
pub struct MemoryConfig {
    data: HashMap<String, String>,
}

impl MemoryConfig {
    /// Create a new empty memory config
    pub fn new() -> Self {
        Self {
            data: HashMap::new(),
        }
    }

    /// Set a configuration value
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.data.insert(key.into(), value.into());
        self
    }

    /// Set a boolean value
    pub fn set_bool(&mut self, key: impl Into<String>, value: bool) -> &mut Self {
        self.data.insert(key.into(), value.to_string());
        self
    }

    /// Set an integer value
    pub fn set_i64(&mut self, key: impl Into<String>, value: i64) -> &mut Self {
        self.data.insert(key.into(), value.to_string());
        self
    }

    /// Build from a hashmap
    pub fn from_map(data: HashMap<String, String>) -> Self {
        Self { data }
    }
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ConfigProvider for MemoryConfig {
    fn get(&self, key: &str) -> Option<String> {
        self.data.get(key).cloned()
    }
}

/// Cloudflare KV configuration provider
///
/// Available only when the `cloudflare` feature is enabled.
#[cfg(feature = "cloudflare")]
pub struct KVConfig {
    kv: worker::kv::KvStore,
}

#[cfg(feature = "cloudflare")]
impl KVConfig {
    /// Create a new KV config provider
    pub fn new(kv: worker::kv::KvStore) -> Self {
        Self { kv }
    }
}

#[cfg(feature = "cloudflare")]
#[async_trait]
impl ConfigProvider for KVConfig {
    fn get(&self, key: &str) -> Option<String> {
        // Note: KV lookups are async, but the trait requires sync
        // In production, you'd want to cache config at startup
        // For now, this is a limitation - use MemoryConfig with cached values
        todo!("KV config requires async - use MemoryConfig with cached values")
    }
}

/// Configuration builder for fluent API
pub struct ConfigBuilder {
    data: HashMap<String, String>,
}

impl ConfigBuilder {
    /// Create a new config builder
    pub fn new() -> Self {
        Self {
            data: HashMap::new(),
        }
    }

    /// Set the storage backend
    pub fn storage_backend(mut self, backend: impl Into<String>) -> Self {
        self.data
            .insert("storage_backend".to_string(), backend.into());
        self
    }

    /// Set the storage path
    pub fn storage_path(mut self, path: impl Into<String>) -> Self {
        self.data.insert("storage_path".to_string(), path.into());
        self
    }

    /// Set retention days
    pub fn retention_days(mut self, days: i64) -> Self {
        self.data
            .insert("retention_days".to_string(), days.to_string());
        self
    }

    /// Enable/disable a feature
    pub fn feature(mut self, name: impl Into<String>, enabled: bool) -> Self {
        self.data.insert(
            format!("honeypot_{}_enabled", name.into()),
            enabled.to_string(),
        );
        self
    }

    /// Set HTTP port
    pub fn http_port(mut self, port: u16) -> Self {
        self.data.insert("http_port".to_string(), port.to_string());
        self
    }

    /// Set HTTPS port
    pub fn https_port(mut self, port: u16) -> Self {
        self.data.insert("https_port".to_string(), port.to_string());
        self
    }

    /// Enable/disable storage (master switch)
    pub fn storage_enabled(mut self, enabled: bool) -> Self {
        self.data
            .insert("storage_enabled".to_string(), enabled.to_string());
        self
    }

    /// Build the configuration
    pub fn build(self) -> MemoryConfig {
        MemoryConfig::from_map(self.data)
    }
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_env_config_key_conversion() {
        let config = EnvConfig::new();

        // Test key to env conversion
        assert_eq!(
            config.key_to_env("storage_backend"),
            "HONEYPOT_STORAGE_BACKEND"
        );
        assert_eq!(config.key_to_env("server.host"), "HONEYPOT_SERVER__HOST");
        assert_eq!(
            config.key_to_env("retention-days"),
            "HONEYPOT_RETENTION_DAYS"
        );
    }

    #[test]
    fn test_memory_config_basic() {
        let mut config = MemoryConfig::new();
        config
            .set("storage_backend", "sqlite")
            .set("retention_days", "30");

        assert_eq!(config.get("storage_backend"), Some("sqlite".to_string()));
        assert_eq!(config.get("retention_days"), Some("30".to_string()));
        assert_eq!(config.get("missing"), None);
    }

    #[test]
    fn test_config_provider_get_bool() {
        let mut config = MemoryConfig::new();
        config
            .set("enabled_true", "true")
            .set("enabled_1", "1")
            .set("enabled_yes", "yes")
            .set("enabled_on", "on")
            .set("disabled", "false");

        assert!(config.get_bool("enabled_true", false));
        assert!(config.get_bool("enabled_1", false));
        assert!(config.get_bool("enabled_yes", false));
        assert!(config.get_bool("enabled_on", false));
        assert!(!config.get_bool("disabled", true));
        assert!(!config.get_bool("missing", false));
    }

    #[test]
    fn test_config_provider_get_i64() {
        let mut config = MemoryConfig::new();
        config.set("port", "8080").set("invalid", "not_a_number");

        assert_eq!(config.get_i64("port", 0), 8080);
        assert_eq!(config.get_i64("invalid", 42), 42); // fallback to default
        assert_eq!(config.get_i64("missing", 100), 100);
    }

    #[test]
    fn test_config_provider_get_u16() {
        let mut config = MemoryConfig::new();
        config.set("port", "443");

        assert_eq!(config.get_u16("port", 0), 443);
        assert_eq!(config.get_u16("missing", 80), 80);
    }

    #[test]
    fn test_config_provider_get_string() {
        let mut config = MemoryConfig::new();
        config.set("path", "/tmp/events");

        assert_eq!(config.get_string("path", "/default"), "/tmp/events");
        assert_eq!(config.get_string("missing", "/default"), "/default");
    }

    #[test]
    fn test_feature_flags() {
        let mut config = MemoryConfig::new();
        config
            .set("honeypot_http_enabled", "true")
            .set("honeypot_ssh_enabled", "false")
            .set("honeypot_ftp_enabled", "1");

        assert!(config.is_enabled("http"));
        assert!(!config.is_enabled("ssh"));
        assert!(config.is_enabled("ftp"));
        assert!(config.is_enabled("missing")); // defaults to true
    }

    #[test]
    fn test_storage_backend() {
        let mut config = MemoryConfig::new();
        config.set("storage_backend", "null");

        assert_eq!(config.storage_backend(), "null");

        // Test default
        let empty_config = MemoryConfig::new();
        assert_eq!(empty_config.storage_backend(), "sqlite");
    }

    #[test]
    fn test_retention_days() {
        let mut config = MemoryConfig::new();
        config.set("retention_days", "90");

        assert_eq!(config.retention_days(), 90);

        // Test default
        let empty_config = MemoryConfig::new();
        assert_eq!(empty_config.retention_days(), 30);
    }

    #[test]
    fn test_storage_enabled_master_switch() {
        let mut config = MemoryConfig::new();
        config.set("storage_enabled", "false");

        assert!(!config.storage_enabled());

        let enabled_config = MemoryConfig::new();
        assert!(enabled_config.storage_enabled());
    }

    #[test]
    fn test_config_builder() {
        let config = ConfigBuilder::new()
            .storage_backend("file")
            .storage_path("./events")
            .retention_days(7)
            .http_port(8080)
            .storage_enabled(false)
            .feature("ssh", true)
            .build();

        assert_eq!(config.storage_backend(), "file");
        assert_eq!(config.storage_path(), "./events");
        assert_eq!(config.retention_days(), 7);
        assert_eq!(config.http_port(), 8080);
        assert!(!config.storage_enabled());
        assert!(config.is_enabled("ssh"));
    }

    #[test]
    fn test_webhook_url() {
        let mut config = MemoryConfig::new();
        config.set("webhook_url", "https://hooks.slack.com/xxx");

        assert_eq!(
            config.webhook_url(),
            Some("https://hooks.slack.com/xxx".to_string())
        );

        let empty_config = MemoryConfig::new();
        assert_eq!(empty_config.webhook_url(), None);
    }

    #[test]
    fn test_alert_threshold() {
        let mut config = MemoryConfig::new();
        config.set("alert_threshold", "500");

        assert_eq!(config.alert_threshold(), 500);

        let default_config = MemoryConfig::new();
        assert_eq!(default_config.alert_threshold(), 100);
    }
}
