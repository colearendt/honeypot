//! Tests for the storage trait interface
//!
//! These tests verify that any Storage implementation adheres to the contract
//! defined by the trait. They use a mock implementation to test the interface
//! independently of any real database.

use async_trait::async_trait;
use honeypot::storage::{
    AttackEvent, CountryStat, CredentialStat, IpStat, LocationStat, PathStat, ServiceStat,
    StatsResponse, Storage,
};
use std::sync::{Arc, Mutex};

/// Mock storage implementation for testing the trait interface
#[derive(Debug, Default)]
struct MockStorage {
    events: Arc<Mutex<Vec<AttackEvent>>>,
    should_fail_insert: Arc<Mutex<bool>>,
}

#[async_trait]
impl Storage for MockStorage {
    async fn insert_event(&self, event: &AttackEvent) -> anyhow::Result<i64> {
        if *self.should_fail_insert.lock().unwrap() {
            return Err(anyhow::anyhow!("Simulated insert failure"));
        }

        let mut events = self.events.lock().unwrap();
        let id = events.len() as i64 + 1;
        let mut event = event.clone();
        event.id = Some(id);
        events.push(event);
        Ok(id)
    }

    async fn get_recent_events(&self, limit: i32) -> anyhow::Result<Vec<AttackEvent>> {
        let events = self.events.lock().unwrap();
        let count = std::cmp::min(limit as usize, events.len());
        let mut result: Vec<_> = events.iter().rev().take(count).cloned().collect();
        result.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        Ok(result)
    }

    async fn get_stats(&self, _hours: i64) -> anyhow::Result<StatsResponse> {
        let events = self.events.lock().unwrap();

        // Aggregate services
        use std::collections::HashMap;
        let mut service_counts: HashMap<String, i64> = HashMap::new();
        for event in events.iter() {
            *service_counts.entry(event.service.clone()).or_insert(0) += 1;
        }

        let services: Vec<_> = service_counts
            .into_iter()
            .map(|(service, count)| ServiceStat { service, count })
            .collect();

        Ok(StatsResponse {
            total: events.len() as i64,
            services,
            credentials: vec![],
            paths: vec![],
        })
    }

    async fn get_country_stats(&self, _hours: i64) -> anyhow::Result<Vec<CountryStat>> {
        let events = self.events.lock().unwrap();
        use std::collections::HashMap;
        let mut counts: HashMap<String, i64> = HashMap::new();

        for event in events.iter() {
            if let Some(ref country) = event.country_code {
                *counts.entry(country.clone()).or_insert(0) += 1;
            }
        }

        let total = events.len() as f64;
        let mut stats: Vec<_> = counts
            .into_iter()
            .map(|(country_code, count)| CountryStat {
                country_code,
                count,
                percentage: (count as f64 / total) * 100.0,
            })
            .collect();

        stats.sort_by(|a, b| b.count.cmp(&a.count));
        Ok(stats)
    }

    async fn get_location_stats(&self, _hours: i64, limit: i32) -> anyhow::Result<Vec<LocationStat>> {
        let events = self.events.lock().unwrap();
        let mut result = vec![];

        for event in events.iter().rev().take(limit as usize) {
            if let (Some(lat), Some(lon)) = (event.latitude, event.longitude) {
                result.push(LocationStat {
                    latitude: lat,
                    longitude: lon,
                    count: 1,
                    ip: event.ip.clone(),
                    country_code: event.country_code.clone(),
                });
            }
        }

        Ok(result)
    }

    async fn get_top_ips_by_requests(&self, _hours: i64, limit: i32) -> anyhow::Result<Vec<IpStat>> {
        let events = self.events.lock().unwrap();
        use std::collections::HashMap;
        let mut counts: HashMap<String, (i64, Option<String>, i64)> = HashMap::new();

        for event in events.iter() {
            let entry = counts.entry(event.ip.clone()).or_insert((0, None, 0));
            entry.0 += 1;
            entry.1 = event.country_code.clone();
            entry.2 += event.request_size as i64;
        }

        let mut stats: Vec<_> = counts
            .into_iter()
            .map(|(ip, (count, country_code, bytes))| IpStat {
                ip,
                country_code,
                request_count: count,
                total_bytes: bytes,
            })
            .collect();

        stats.sort_by(|a, b| b.request_count.cmp(&a.request_count));
        stats.truncate(limit as usize);
        Ok(stats)
    }

    async fn get_top_ips_by_bandwidth(&self, _hours: i64, limit: i32) -> anyhow::Result<Vec<IpStat>> {
        let events = self.events.lock().unwrap();
        use std::collections::HashMap;
        let mut counts: HashMap<String, (i64, Option<String>, i64)> = HashMap::new();

        for event in events.iter() {
            let entry = counts.entry(event.ip.clone()).or_insert((0, None, 0));
            entry.0 += 1;
            entry.1 = event.country_code.clone();
            entry.2 += event.request_size as i64;
        }

        let mut stats: Vec<_> = counts
            .into_iter()
            .map(|(ip, (count, country_code, bytes))| IpStat {
                ip,
                country_code,
                request_count: count,
                total_bytes: bytes,
            })
            .collect();

        stats.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        stats.truncate(limit as usize);
        Ok(stats)
    }

    async fn get_total_bytes(&self, _hours: i64) -> anyhow::Result<i64> {
        let events = self.events.lock().unwrap();
        Ok(events.iter().map(|e| e.request_size as i64).sum())
    }

    async fn get_total_count(&self) -> anyhow::Result<i64> {
        let events = self.events.lock().unwrap();
        Ok(events.len() as i64)
    }

    async fn get_recent_credentials(&self, limit: i32) -> anyhow::Result<Vec<(String, String)>> {
        let events = self.events.lock().unwrap();
        let mut result = vec![];

        for event in events.iter().rev() {
            if let (Some(ref username), Some(ref password)) = (&event.username, &event.password) {
                result.push((username.clone(), password.clone()));
                if result.len() >= limit as usize {
                    break;
                }
            }
        }

        Ok(result)
    }

    async fn get_recent_commands(&self, limit: i32) -> anyhow::Result<Vec<String>> {
        let events = self.events.lock().unwrap();
        let mut result = vec![];

        for event in events.iter().rev() {
            if event.service == "ssh" || event.service == "telnet" {
                if let Some(ref payload) = event.payload {
                    if let Ok(commands) = String::from_utf8(payload.clone()) {
                        for cmd in commands.lines() {
                            result.push(cmd.to_string());
                            if result.len() >= limit as usize {
                                return Ok(result);
                            }
                        }
                    }
                }
            }
        }

        Ok(result)
    }

    async fn aggregate_day(&self, _day_bucket: i64) -> anyhow::Result<()> {
        // Mock implementation - no-op
        Ok(())
    }

    async fn get_days_needing_rollup(&self) -> anyhow::Result<Vec<i64>> {
        // Mock implementation - return empty
        Ok(vec![])
    }

    async fn prune_old_events(&self, _days: i64) -> anyhow::Result<u64> {
        // Mock implementation - no-op
        Ok(0)
    }

    async fn get_stats_hybrid(&self, hours: i64) -> anyhow::Result<StatsResponse> {
        // Mock delegates to regular stats
        self.get_stats(hours).await
    }
}

impl MockStorage {
    fn new() -> Self {
        Self::default()
    }

    fn with_failure_on_insert(self) -> Self {
        *self.should_fail_insert.lock().unwrap() = true;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_event(ip: &str, service: &str) -> AttackEvent {
        AttackEvent::new(ip, service, 80, "test request")
    }

    #[tokio::test]
    async fn test_insert_and_retrieve() {
        let storage = MockStorage::new();

        let event = create_test_event("1.2.3.4", "http");
        let id = storage.insert_event(&event).await.unwrap();

        assert_eq!(id, 1);

        let events = storage.get_recent_events(10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ip, "1.2.3.4");
    }

    #[tokio::test]
    async fn test_recent_events_ordering() {
        let storage = MockStorage::new();

        // Insert multiple events
        for i in 0..5 {
            let event = create_test_event(&format!("192.168.1.{}", i), "http");
            storage.insert_event(&event).await.unwrap();
        }

        let events = storage.get_recent_events(3).await.unwrap();
        assert_eq!(events.len(), 3);
        // Should be in reverse order (newest first)
        assert_eq!(events[0].ip, "192.168.1.4");
        assert_eq!(events[2].ip, "192.168.1.2");
    }

    #[tokio::test]
    async fn test_stats_aggregation() {
        let storage = MockStorage::new();

        // Insert events with different services
        storage.insert_event(&create_test_event("1.1.1.1", "http")).await.unwrap();
        storage.insert_event(&create_test_event("2.2.2.2", "http")).await.unwrap();
        storage.insert_event(&create_test_event("3.3.3.3", "ssh")).await.unwrap();
        storage.insert_event(&create_test_event("4.4.4.4", "ftp")).await.unwrap();

        let stats = storage.get_stats(24).await.unwrap();

        assert_eq!(stats.total, 4);
        assert_eq!(stats.services.len(), 3);

        // Verify service counts
        let http_count = stats
            .services
            .iter()
            .find(|s| s.service == "http")
            .map(|s| s.count)
            .unwrap_or(0);
        assert_eq!(http_count, 2);
    }

    #[tokio::test]
    async fn test_country_stats() {
        let storage = MockStorage::new();

        storage
            .insert_event(&create_test_event("1.1.1.1", "http").with_geo("US", 0.0, 0.0))
            .await
            .unwrap();
        storage
            .insert_event(&create_test_event("2.2.2.2", "http").with_geo("US", 0.0, 0.0))
            .await
            .unwrap();
        storage
            .insert_event(&create_test_event("3.3.3.3", "ssh").with_geo("CN", 0.0, 0.0))
            .await
            .unwrap();

        let stats = storage.get_country_stats(24).await.unwrap();

        assert_eq!(stats.len(), 2);
        let us_stat = stats.iter().find(|s| s.country_code == "US").unwrap();
        assert_eq!(us_stat.count, 2);
        assert_eq!(us_stat.percentage, 66.66666666666666); // 2/3
    }

    #[tokio::test]
    async fn test_top_ips_by_requests() {
        let storage = MockStorage::new();

        // Insert multiple events from same IP
        for _ in 0..5 {
            storage
                .insert_event(&create_test_event("10.0.0.1", "http"))
                .await
                .unwrap();
        }
        for _ in 0..3 {
            storage
                .insert_event(&create_test_event("10.0.0.2", "http"))
                .await
                .unwrap();
        }
        storage.insert_event(&create_test_event("10.0.0.3", "http")).await.unwrap();

        let top_ips = storage.get_top_ips_by_requests(24, 2).await.unwrap();

        assert_eq!(top_ips.len(), 2);
        assert_eq!(top_ips[0].ip, "10.0.0.1");
        assert_eq!(top_ips[0].request_count, 5);
    }

    #[tokio::test]
    async fn test_recent_credentials() {
        let storage = MockStorage::new();

        storage
            .insert_event(&AttackEvent::new("1.1.1.1", "ssh", 22, "test").with_credentials("admin", "pass1"))
            .await
            .unwrap();
        storage
            .insert_event(&AttackEvent::new("2.2.2.2", "ftp", 21, "test").with_credentials("root", "pass2"))
            .await
            .unwrap();
        storage.insert_event(&AttackEvent::new("3.3.3.3", "http", 80, "test")).await.unwrap();

        let creds = storage.get_recent_credentials(10).await.unwrap();

        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0], ("root".to_string(), "pass2".to_string()));
        assert_eq!(creds[1], ("admin".to_string(), "pass1".to_string()));
    }

    #[tokio::test]
    async fn test_error_handling() {
        let storage = MockStorage::new().with_failure_on_insert();

        let event = create_test_event("1.2.3.4", "http");
        let result = storage.insert_event(&event).await;

        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("Simulated insert failure"));
    }

    #[tokio::test]
    async fn test_total_bytes() {
        let storage = MockStorage::new();

        storage
            .insert_event(&AttackEvent::new("1.1.1.1", "http", 80, "test").with_request_size(100))
            .await
            .unwrap();
        storage
            .insert_event(&AttackEvent::new("2.2.2.2", "http", 80, "test").with_request_size(200))
            .await
            .unwrap();
        storage
            .insert_event(&AttackEvent::new("3.3.3.3", "http", 80, "test").with_request_size(300))
            .await
            .unwrap();

        let total = storage.get_total_bytes(24).await.unwrap();
        assert_eq!(total, 600);
    }

    #[tokio::test]
    async fn test_recent_commands() {
        let storage = MockStorage::new();

        storage
            .insert_event(
                &AttackEvent::new("1.1.1.1", "ssh", 22, "test").with_payload(b"ls -la\nwhoami".to_vec()),
            )
            .await
            .unwrap();
        storage
            .insert_event(
                &AttackEvent::new("2.2.2.2", "telnet", 23, "test").with_payload(b"uptime".to_vec()),
            )
            .await
            .unwrap();

        let commands = storage.get_recent_commands(10).await.unwrap();

        assert_eq!(commands.len(), 3);
        assert!(commands.contains(&"uptime".to_string()));
    }
}
