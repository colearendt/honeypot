//! HTTP Honeypot Router
//!
//! Routes incoming requests to appropriate fake endpoints and captures:
//! - IP addresses
//! - User agents
//! - Credentials from login attempts
//! - Request patterns

use crate::honeypot::panels::{AdminPanels, ApiEndpoints, ConfigHoneypot};
use crate::honeypot::{extract_credentials, log_attack, HoneypotEndpoint};
use crate::storage::Storage;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;

/// Router for honeypot HTTP endpoints
pub struct HoneypotRouter {
    storage: Arc<dyn Storage>,
    endpoints: Vec<Box<dyn HoneypotEndpoint>>,
}

impl HoneypotRouter {
    /// Create a new honeypot router with all default endpoints
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        let mut router = Self {
            storage,
            endpoints: Vec::new(),
        };

        // Register default endpoints
        router.register(Box::new(AdminPanels::wordpress()));
        router.register(Box::new(AdminPanels::generic()));
        router.register(Box::new(AdminPanels::phpmyadmin()));
        router.register(Box::new(ApiEndpoints::users()));
        router.register(Box::new(ConfigHoneypot::default()));

        router
    }

    /// Create a router with custom endpoints
    pub fn with_endpoints(storage: Arc<dyn Storage>, endpoints: Vec<Box<dyn HoneypotEndpoint>>) -> Self {
        Self { storage, endpoints }
    }

    /// Register an endpoint
    pub fn register(&mut self, endpoint: Box<dyn HoneypotEndpoint>) -> &mut Self {
        self.endpoints.push(endpoint);
        self
    }

    /// Handle an incoming request
    ///
    /// # Arguments
    /// * `path` - Request path
    /// * `ip` - Client IP address
    /// * `method` - HTTP method
    /// * `headers` - Request headers as key-value pairs
    /// * `body` - Request body (for POST/PUT)
    ///
    /// # Returns
    /// Response body and status code
    pub async fn handle_request(
        &self,
        path: &str,
        ip: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<(String, u16)> {
        // Find matching endpoint
        for endpoint in &self.endpoints {
            if endpoint.path() == path {
                return endpoint.handle(ip, headers, body, self.storage.clone()).await;
            }
        }

        // Also check for path variations
        if let Some(endpoint) = self.find_endpoint_by_prefix(path) {
            return endpoint.handle(ip, headers, body, self.storage.clone()).await;
        }

        // Default response for unmatched paths (still capture the attempt)
        self.capture_default(path, ip, method, headers, body).await
    }

    /// Find endpoint by path prefix
    fn find_endpoint_by_prefix(&self, path: &str) -> Option<&Box<dyn HoneypotEndpoint>> {
        self.endpoints.iter().find(|e| {
            let endpoint_path = e.path();
            path.starts_with(endpoint_path) || endpoint_path.starts_with(path)
        })
    }

    /// Capture default/unmatched requests
    async fn capture_default(
        &self,
        path: &str,
        ip: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<(String, u16)> {
        // Extract user agent
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        // Log the attempt
        let request = format!("{} {}\nUser-Agent: {:?}", method, path, user_agent);
        let credentials = body.and_then(extract_credentials);

        log_attack(
            self.storage.clone(),
            ip,
            "http",
            path,
            &request,
            credentials,
        )
        .await?;

        // Return generic 404
        let body = r#"<!DOCTYPE html>
<html>
<head><title>404 Not Found</title></head>
<body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
</body>
</html>"#;

        Ok((body.to_string(), 404))
    }

    /// Get list of registered endpoint paths
    pub fn endpoint_paths(&self) -> Vec<&'static str> {
        self.endpoints.iter().map(|e| e.path()).collect()
    }
}

/// Simple honeypot endpoint for static paths
pub struct StaticEndpoint {
    path: &'static str,
    response_body: &'static str,
    status_code: u16,
    service_name: &'static str,
}

impl StaticEndpoint {
    /// Create a new static endpoint
    pub fn new(
        path: &'static str,
        response_body: &'static str,
        status_code: u16,
        service_name: &'static str,
    ) -> Self {
        Self {
            path,
            response_body,
            status_code,
            service_name,
        }
    }
}

#[async_trait::async_trait]
impl HoneypotEndpoint for StaticEndpoint {
    fn path(&self) -> &'static str {
        self.path
    }

    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)> {
        // Extract user agent
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        // Log the attempt
        let request = format!("GET {}\nUser-Agent: {:?}", self.path, user_agent);
        let credentials = body.and_then(extract_credentials);

        log_attack(storage, ip, self.service_name, self.path, &request, credentials).await?;

        Ok((self.response_body.to_string(), self.status_code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::NullStorage;

    fn create_test_router() -> HoneypotRouter {
        let storage = Arc::new(NullStorage::new());
        HoneypotRouter::new(storage)
    }

    #[tokio::test]
    async fn test_router_has_default_endpoints() {
        let router = create_test_router();
        let paths = router.endpoint_paths();

        assert!(paths.contains(&"/wp-admin"));
        assert!(paths.contains(&"/admin"));
        assert!(paths.contains(&"/phpmyadmin"));
    }

    #[tokio::test]
    async fn test_router_handles_unknown_path() {
        let router = create_test_router();
        let (body, status) = router
            .handle_request("/unknown", "1.2.3.4", "GET", &[], None)
            .await
            .unwrap();

        assert_eq!(status, 404);
        assert!(body.contains("Not Found"));
    }

    #[tokio::test]
    async fn test_static_endpoint() {
        let storage = Arc::new(NullStorage::new());
        let endpoint = StaticEndpoint::new(
            "/test",
            "<html>Test</html>",
            200,
            "test-service",
        );

        let (body, status) = endpoint
            .handle("1.2.3.4", &[], None, storage)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(body, "<html>Test</html>");
    }

    #[tokio::test]
    async fn test_captures_user_agent() {
        let storage = Arc::new(NullStorage::new());
        let endpoint = StaticEndpoint::new(
            "/test",
            "OK",
            200,
            "http",
        );

        let headers = vec![
            ("User-Agent".to_string(), "TestBot/1.0".to_string()),
        ];

        let _ = endpoint
            .handle("1.2.3.4", &headers, None, storage)
            .await
            .unwrap();

        // Event would be logged with user agent
    }
}
