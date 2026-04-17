//! Null storage implementation - logs events but doesn't persist them
//!
//! This is useful for:
//! - Testing without database setup
//! - Running in "fire and forget" mode to avoid storage costs
//! - Load testing without storage bottlenecks
//! - Development environments
//!
//! # Example
//! ```
//! use honeypot::storage::NullStorage;
//!
//! let storage = NullStorage::new();
//! // Events are logged but not stored
//! ```

use crate::storage::{
    AttackEvent, CountryStat, CredentialStat, IpStat, LocationStat, PathStat, ServiceStat,
    StatsResponse, Storage,
};
use anyhow::Result;
use async_trait::async_trait;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tracing::{debug, info};

/// Storage implementation that doesn't persist data
///
/// Events are logged at INFO level but not stored.
/// Statistics return empty or zero values.
pub struct NullStorage {
    /// Track how many events we've "processed" (for debugging)
    event_count: Arc<AtomicU64>,
}

impl NullStorage {
    /// Create a new null storage instance
    pub fn new() -> Self {
        Self {
            event_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Get the number of events processed (for metrics)
    pub fn event_count(&self) -> u64 {
        self.event_count.load(Ordering::Relaxed)
    }
}

impl Default for NullStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Storage for NullStorage {
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64> {
        let count = self.event_count.fetch_add(1, Ordering::Relaxed) + 1;

        // Log the event at INFO level so it's not lost entirely
        info!(
            ip = %event.ip,
            service = %event.service,
            port = event.port,
            country = ?event.country_code,
            has_creds = event.username.is_some(),
            "[NULL STORAGE] Event received (not persisted)"
        );

        // Log credentials separately for security visibility
        if let (Some(ref username), Some(ref password)) = (&event.username, &event.password) {
            info!(
                ip = %event.ip,
                service = %event.service,
                username = %username,
                password = %password,
                "[NULL STORAGE] Credentials captured"
            );
        }

        // Return a synthetic ID based on count
        Ok(count as i64)
    }

    async fn get_recent_events(&self, _limit: i32) -> Result<Vec<AttackEvent>> {
        debug!("[NULL STORAGE] get_recent_events called (returning empty)");
        Ok(vec![])
    }

    async fn get_stats(&self, _hours: i64) -> Result<StatsResponse> {
        debug!("[NULL STORAGE] get_stats called (returning zeros)");
        Ok(StatsResponse {
            total: 0,
            services: vec![],
            credentials: vec![],
            paths: vec![],
        })
    }

    async fn get_country_stats(&self, _hours: i64) -> Result<Vec<CountryStat>> {
        Ok(vec![])
    }

    async fn get_location_stats(&self, _hours: i64, _limit: i32) -> Result<Vec<LocationStat>> {
        Ok(vec![])
    }

    async fn get_top_ips_by_requests(&self, _hours: i64, _limit: i32) -> Result<Vec<IpStat>> {
        Ok(vec![])
    }

    async fn get_top_ips_by_bandwidth(&self, _hours: i64, _limit: i32) -> Result<Vec<IpStat>> {
        Ok(vec![])
    }

    async fn get_total_bytes(&self, _hours: i64) -> Result<i64> {
        Ok(0)
    }

    async fn get_total_count(&self) -> Result<i64> {
        Ok(0)
    }

    async fn get_recent_credentials(&self, _limit: i32) -> Result<Vec<(String, String)>> {
        Ok(vec![])
    }

    async fn get_recent_commands(&self, _limit: i32) -> Result<Vec<String>> {
        Ok(vec![])
    }

    async fn aggregate_day(&self, _day_bucket: i64) -> Result<()> {
        debug!("[NULL STORAGE] aggregate_day called (no-op)");
        Ok(())
    }

    async fn get_days_needing_rollup(&self) -> Result<Vec<i64>> {
        Ok(vec![])
    }

    async fn prune_old_events(&self, _days: i64) -> Result<u64> {
        Ok(0)
    }

    async fn get_stats_hybrid(&self, _hours: i64) -> Result<StatsResponse> {
        self.get_stats(0).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_null_storage_insert() {
        let storage = NullStorage::new();

        let event = AttackEvent::new("1.2.3.4", "http", 80, "GET /test");
        let id = storage.insert_event(&event).await.unwrap();

        assert!(id > 0);
        assert_eq!(storage.event_count(), 1);
    }

    #[tokio::test]
    async fn test_null_storage_returns_empty() {
        let storage = NullStorage::new();

        // Insert some events
        for i in 0..5 {
            let event = AttackEvent::new(&format!("192.168.1.{}", i), "http", 80, "test");
            storage.insert_event(&event).await.unwrap();
        }

        // All queries should return empty/zero
        assert_eq!(storage.get_recent_events(10).await.unwrap().len(), 0);
        assert_eq!(storage.get_total_count().await.unwrap(), 0);
        assert_eq!(storage.get_total_bytes(24).await.unwrap(), 0);

        let stats = storage.get_stats(24).await.unwrap();
        assert_eq!(stats.total, 0);
        assert!(stats.services.is_empty());
    }

    #[tokio::test]
    async fn test_null_storage_aggregation_noop() {
        let storage = NullStorage::new();

        // Should not error
        storage.aggregate_day(1234567890).await.unwrap();
        storage.prune_old_events(30).await.unwrap();

        // Nothing to rollup
        let days = storage.get_days_needing_rollup().await.unwrap();
        assert!(days.is_empty());
    }

    #[tokio::test]
    async fn test_null_storage_credentials_logged() {
        let storage = NullStorage::new();

        let event = AttackEvent::new("1.2.3.4", "ssh", 22, "auth attempt")
            .with_credentials("admin", "secret123");

        storage.insert_event(&event).await.unwrap();

        // Credentials aren't stored but event count increments
        assert_eq!(storage.event_count(), 1);

        // Query returns empty
        let creds = storage.get_recent_credentials(10).await.unwrap();
        assert!(creds.is_empty());
    }
}
