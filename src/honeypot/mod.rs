//! HTTP Honeypot handlers for Cloudflare Workers
//!
//! This module provides fake vulnerable web applications to capture:
//! - Credential stuffing attempts
//! - Scanner fingerprints
//! - Bot behavior patterns
//!
//! # Available Endpoints
//! - `/wp-admin` - Fake WordPress admin
//! - `/admin` - Generic admin panel
//! - `/phpmyadmin` - Fake database admin
//! - `/api/v1/users` - Fake REST API
//! - `/config.json` - Honeytoken config file
//!
//! # Usage
//! ```
//! use honeypot::honeypot::HoneypotRouter;
//!
//! let router = HoneypotRouter::new(storage);
//! ```

use crate::storage::{AttackEvent, Storage};
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Arc;

pub mod http;
pub mod panels;

pub use http::HoneypotRouter;
pub use panels::AdminPanels;

/// Trait for honeypot endpoints
#[async_trait]
pub trait HoneypotEndpoint: Send + Sync {
    /// The URL path this endpoint handles
    fn path(&self) -> &'static str;

    /// Handle an incoming request
    ///
    /// # Arguments
    /// * `ip` - Client IP address
    /// * `headers` - Request headers
    /// * `body` - Request body (for POST/PUT)
    /// * `storage` - Storage implementation for event logging
    ///
    /// # Returns
    /// HTTP response body and status code
    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)>;
}

/// Extract credentials from form data
pub fn extract_credentials(body: &str) -> Option<(String, String)> {
    // Common form field names
    let username_fields = ["username", "user", "login", "email", "admin", "name"];
    let password_fields = ["password", "pass", "pwd", "passwd"];

    let mut username = None;
    let mut password = None;

    // Simple form parsing (URL-encoded)
    for pair in body.split('&') {
        let parts: Vec<&str> = pair.splitn(2, '=').collect();
        if parts.len() != 2 {
            continue;
        }

        let key = parts[0].to_lowercase();
        let value = urlencoding::decode(parts[1]).ok()?.to_string();

        if username.is_none() && username_fields.iter().any(|f| key.contains(f)) {
            username = Some(value.clone());
        }

        if password.is_none() && password_fields.iter().any(|f| key.contains(f)) {
            password = Some(value);
        }
    }

    match (username, password) {
        (Some(u), Some(p)) => Some((u, p)),
        _ => None,
    }
}

/// Log an attack event to storage
pub async fn log_attack(
    storage: Arc<dyn Storage>,
    ip: &str,
    service: &str,
    path: &str,
    request: &str,
    credentials: Option<(String, String)>,
) -> Result<()> {
    let mut event = AttackEvent::new(ip.to_string(), service.to_string(), 80, request.to_string())
        .with_http_path(path);

    if let Some((username, password)) = credentials {
        event = event.with_credentials(username, password);
    }

    storage.insert_event(&event).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_credentials_standard_form() {
        let body = "username=admin&password=secret123";
        let result = extract_credentials(body);
        assert_eq!(result, Some(("admin".to_string(), "secret123".to_string())));
    }

    #[test]
    fn test_extract_credentials_wordpress() {
        let body = "log=admin&pwd=wordpress_pass";
        let result = extract_credentials(body);
        assert_eq!(result, Some(("admin".to_string(), "wordpress_pass".to_string())));
    }

    #[test]
    fn test_extract_credentials_missing() {
        let body = "other=value";
        let result = extract_credentials(body);
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_credentials_encoded() {
        let body = "username=user%40example.com&password=pass%23123";
        let result = extract_credentials(body);
        assert_eq!(result, Some(("user@example.com".to_string(), "pass#123".to_string())));
    }
}
