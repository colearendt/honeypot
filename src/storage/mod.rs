//! Storage abstraction layer for honeypot data
//!
//! This module provides a trait-based storage system that supports multiple backends:
//! - SQLite for local development
//! - D1 for Cloudflare Workers
//! - Hybrid for cost optimization (D1 hot + R2 archive)
//!
//! # Example
//! ```
//! use honeypot::storage::{Storage, SqliteStorage};
//!
//! let storage = SqliteStorage::new("honeypot.db").await?;
//! let events = storage.get_recent_events(10).await?;
//! ```

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Core storage trait for all honeypot data operations
///
/// Implementations must be Send + Sync for use across async boundaries.
/// All methods return `anyhow::Result` for flexible error handling.
#[async_trait]
pub trait Storage: Send + Sync {
    /// Insert a new attack event into storage
    ///
    /// # Arguments
    /// * `event` - The attack event to store
    ///
    /// # Returns
    /// The ID of the inserted event (database-specific)
    ///
    /// # Errors
    /// Returns error if database connection fails or insert fails
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64>;

    /// Get recent attack events ordered by timestamp descending
    ///
    /// # Arguments
    /// * `limit` - Maximum number of events to return
    ///
    /// # Returns
    /// Vector of attack events, may be empty if none found
    async fn get_recent_events(&self, limit: i32) -> Result<Vec<AttackEvent>>;

    /// Get comprehensive statistics for a time period
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    ///
    /// # Returns
    /// StatsResponse containing aggregations
    async fn get_stats(&self, hours: i64) -> Result<StatsResponse>;

    /// Get country-based statistics
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    ///
    /// # Returns
    /// Vector of country stats ordered by count descending
    async fn get_country_stats(&self, hours: i64) -> Result<Vec<CountryStat>>;

    /// Get location data for mapping
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    /// * `limit` - Maximum number of points to return
    async fn get_location_stats(&self, hours: i64, limit: i32) -> Result<Vec<LocationStat>>;

    /// Get top IPs by request count
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    /// * `limit` - Maximum number of IPs to return
    async fn get_top_ips_by_requests(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>>;

    /// Get top IPs by bandwidth
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    /// * `limit` - Maximum number of IPs to return
    async fn get_top_ips_by_bandwidth(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>>;

    /// Get total traffic bytes for a time period
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    async fn get_total_bytes(&self, hours: i64) -> Result<i64>;

    /// Get total count of all events
    async fn get_total_count(&self) -> Result<i64>;

    /// Get recent captured credentials
    ///
    /// # Arguments
    /// * `limit` - Maximum number of credentials to return
    async fn get_recent_credentials(&self, limit: i32) -> Result<Vec<(String, String)>>;

    /// Get recent commands from SSH/Telnet sessions
    ///
    /// # Arguments
    /// * `limit` - Maximum number of commands to return
    async fn get_recent_commands(&self, limit: i32) -> Result<Vec<String>>;

    /// Aggregate a day's worth of data into rollup tables
    ///
    /// # Arguments
    /// * `day_bucket` - Unix timestamp for the start of the day (UTC midnight)
    ///
    /// # Errors
    /// Returns error if aggregation fails or day already processed
    async fn aggregate_day(&self, day_bucket: i64) -> Result<()>;

    /// Get list of days that need rollup aggregation
    ///
    /// Returns timestamps for days that have events but no rollup entry
    async fn get_days_needing_rollup(&self) -> Result<Vec<i64>>;

    /// Delete events older than retention period
    ///
    /// # Arguments
    /// * `days` - Retention period in days
    async fn prune_old_events(&self, days: i64) -> Result<u64>;

    /// Get statistics using hybrid approach (rollup + recent live data)
    ///
    /// More efficient for large time ranges by combining rollup data
    /// with recent live data.
    ///
    /// # Arguments
    /// * `hours` - Number of hours to look back
    async fn get_stats_hybrid(&self, hours: i64) -> Result<StatsResponse>;
}

/// Attack event representing a single honeypot interaction
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackEvent {
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    pub ip: String,
    pub country_code: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub service: String,
    pub port: u16,
    pub request: String,
    pub request_size: u32,
    pub http_path: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub user_agent: Option<String>,
    pub payload: Option<Vec<u8>>,
    pub payload_key: Option<String>,
}

impl AttackEvent {
    /// Create a new attack event with required fields
    pub fn new(ip: impl Into<String>, service: impl Into<String>, port: u16, request: impl Into<String>) -> Self {
        Self {
            id: None,
            timestamp: Utc::now(),
            ip: ip.into(),
            country_code: None,
            latitude: None,
            longitude: None,
            service: service.into(),
            port,
            request: request.into(),
            request_size: 0,
            http_path: None,
            username: None,
            password: None,
            user_agent: None,
            payload: None,
            payload_key: None,
        }
    }

    /// Add geographic information
    pub fn with_geo(mut self, country_code: impl Into<String>, lat: f64, lon: f64) -> Self {
        self.country_code = Some(country_code.into());
        self.latitude = Some(lat);
        self.longitude = Some(lon);
        self
    }

    /// Add request size
    pub fn with_request_size(mut self, size: u32) -> Self {
        self.request_size = size;
        self
    }

    /// Add HTTP path
    pub fn with_http_path(mut self, path: impl Into<String>) -> Self {
        self.http_path = Some(path.into());
        self
    }

    /// Add credentials
    pub fn with_credentials(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Add user agent
    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    /// Add payload (for large payloads, use payload_key instead)
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = Some(payload);
        self
    }

    /// Set payload key (for R2 storage)
    pub fn with_payload_key(mut self, key: impl Into<String>) -> Self {
        self.payload_key = Some(key.into());
        self
    }

    /// Set timestamp (primarily for testing)
    pub fn with_timestamp(mut self, timestamp: DateTime<Utc>) -> Self {
        self.timestamp = timestamp;
        self
    }
}

/// Service statistics
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceStat {
    pub service: String,
    pub count: i64,
}

/// Country statistics
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CountryStat {
    pub country_code: String,
    pub count: i64,
    pub percentage: f64,
}

/// Credential statistics
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CredentialStat {
    pub username: String,
    pub password: String,
    pub count: i64,
}

/// Path statistics for HTTP requests
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PathStat {
    pub path: String,
    pub count: i64,
}

/// IP-based statistics
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpStat {
    pub ip: String,
    pub country_code: Option<String>,
    pub request_count: i64,
    pub total_bytes: i64,
}

/// Location data for mapping
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocationStat {
    pub latitude: f64,
    pub longitude: f64,
    pub count: i64,
    pub ip: String,
    pub country_code: Option<String>,
}

/// Comprehensive statistics response
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatsResponse {
    pub total: i64,
    pub services: Vec<ServiceStat>,
    pub credentials: Vec<CredentialStat>,
    pub paths: Vec<PathStat>,
}

// Sub-modules
#[cfg(feature = "standalone")]
pub mod sqlite;
pub mod null;
#[cfg(feature = "standalone")]
pub mod file_dump;
#[cfg(feature = "cloudflare")]
pub mod d1;
#[cfg(feature = "cloudflare")]
pub mod durable_object_sqlite;

// Re-export implementations
#[cfg(feature = "standalone")]
pub use sqlite::SqliteStorage;
pub use null::NullStorage;
#[cfg(feature = "standalone")]
pub use file_dump::FileDumpStorage;
#[cfg(feature = "cloudflare")]
pub use d1::D1Storage;
#[cfg(feature = "cloudflare")]
pub use durable_object_sqlite::DurableObjectSqliteStorage;

/// Storage backend types
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StorageBackend {
    /// SQLite database (default, local development)
    Sqlite,
    /// D1 database (Cloudflare Workers)
    D1,
    /// Null storage (logs only, no persistence)
    Null,
    /// File-based storage (JSON Lines)
    FileDump,
    /// Hybrid (D1 + R2)
    Hybrid,
    /// Durable Object SQLite
    DurableObject,
}

impl std::str::FromStr for StorageBackend {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "sqlite" => Ok(StorageBackend::Sqlite),
            "d1" => Ok(StorageBackend::D1),
            "null" | "blackhole" | "none" => Ok(StorageBackend::Null),
            "file" | "filedump" | "json" => Ok(StorageBackend::FileDump),
            "hybrid" => Ok(StorageBackend::Hybrid),
            "durable_object" | "do" => Ok(StorageBackend::DurableObject),
            _ => Err(format!("Unknown storage backend: {}", s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attack_event_builder() {
        let event = AttackEvent::new("1.2.3.4", "http", 80, "GET /test")
            .with_geo("US", 37.7749, -122.4194)
            .with_request_size(100)
            .with_http_path("/test")
            .with_credentials("admin", "password123")
            .with_user_agent("Mozilla/5.0");

        assert_eq!(event.ip, "1.2.3.4");
        assert_eq!(event.service, "http");
        assert_eq!(event.port, 80);
        assert_eq!(event.country_code, Some("US".to_string()));
        assert_eq!(event.latitude, Some(37.7749));
        assert_eq!(event.request_size, 100);
        assert_eq!(event.http_path, Some("/test".to_string()));
        assert_eq!(event.username, Some("admin".to_string()));
        assert_eq!(event.password, Some("password123".to_string()));
        assert_eq!(event.user_agent, Some("Mozilla/5.0".to_string()));
    }

    #[test]
    fn test_stats_response_default() {
        let stats = StatsResponse {
            total: 0,
            services: vec![],
            credentials: vec![],
            paths: vec![],
        };

        assert_eq!(stats.total, 0);
        assert!(stats.services.is_empty());
    }
}
