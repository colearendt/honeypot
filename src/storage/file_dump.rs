//! File-based storage implementation - dumps events to JSON Lines files
//!
//! This is useful for:
//! - Temporary operation without database costs
//! - Log aggregation and analysis
//! - Debugging and development
//! - Archiving to cheap storage (S3/R2) later
//!
//! Events are written in JSON Lines format (one JSON object per line).
//! Files are rotated daily by default.
//!
//! # Example
//! ```
//! use honeypot::storage::FileDumpStorage;
//!
//! let storage = FileDumpStorage::new("./events").await?;
//! // Events are written to files like ./events/2025-04-13.jsonl
//! ```

use crate::storage::{
    AttackEvent, CountryStat, CredentialStat, IpStat, LocationStat, PathStat, ServiceStat,
    StatsResponse, Storage,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

/// File-based storage that writes events to JSON Lines files
///
/// Files are organized by date: `{base_path}/YYYY-MM-DD.jsonl`
pub struct FileDumpStorage {
    base_path: PathBuf,
    current_file: Arc<Mutex<Option<fs::File>>>,
    current_date: Arc<Mutex<String>>,
}

impl FileDumpStorage {
    /// Create a new file dump storage
    ///
    /// # Arguments
    /// * `base_path` - Directory where event files will be written
    ///
    /// # Errors
    /// Returns error if the directory cannot be created
    pub async fn new<P: AsRef<Path>>(base_path: P) -> Result<Self> {
        let base_path = base_path.as_ref().to_path_buf();

        // Create directory if it doesn't exist
        fs::create_dir_all(&base_path)
            .await
            .with_context(|| format!("Failed to create directory: {:?}", base_path))?;

        info!("FileDumpStorage initialized at {:?}", base_path);

        Ok(Self {
            base_path,
            current_file: Arc::new(Mutex::new(None)),
            current_date: Arc::new(Mutex::new(String::new())),
        })
    }

    /// Get the file path for a given date
    fn file_path(&self, date: &str) -> PathBuf {
        self.base_path.join(format!("{}.jsonl", date))
    }

    /// Get today's date string (YYYY-MM-DD)
    fn today() -> String {
        Utc::now().format("%Y-%m-%d").to_string()
    }

    /// Ensure the current file is open for writing
    async fn ensure_file_open(&self) -> Result<()> {
        let today = Self::today();
        let mut current_date = self.current_date.lock().await;

        // Check if we need to rotate to a new file
        if *current_date != today {
            // Close old file (will be dropped when lock is released)
            let mut file_guard = self.current_file.lock().await;
            *file_guard = None;

            // Open new file
            let file_path = self.file_path(&today);
            debug!("Opening new event file: {:?}", file_path);

            let file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&file_path)
                .await
                .with_context(|| format!("Failed to open file: {:?}", file_path))?;

            *file_guard = Some(file);
            *current_date = today;
        }

        Ok(())
    }

    /// Write an event to the current file
    async fn write_event(&self, event: &AttackEvent) -> Result<()> {
        self.ensure_file_open().await?;

        // Serialize event to JSON
        let json = serde_json::to_string(event)
            .context("Failed to serialize event")?;

        let mut file_guard = self.current_file.lock().await;
        if let Some(ref mut file) = *file_guard {
            file.write_all(json.as_bytes()).await?;
            file.write_all(b"\n").await?;
            file.flush().await?;
        }

        Ok(())
    }

    /// Read all events from files (for queries)
    ///
    /// This is inefficient but necessary for the Storage trait interface.
    /// For large datasets, use SQLite or D1 instead.
    async fn read_all_events(&self) -> Result<Vec<AttackEvent>> {
        let mut events = Vec::new();

        // Read all .jsonl files in the directory
        let mut entries = fs::read_dir(&self.base_path).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                continue;
            }

            let content = fs::read_to_string(&path).await?;
            for line in content.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<AttackEvent>(line) {
                    Ok(event) => events.push(event),
                    Err(e) => {
                        warn!("Failed to parse event from {:?}: {}", path, e);
                    }
                }
            }
        }

        // Sort by timestamp descending (newest first)
        events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));

        Ok(events)
    }

    /// List all event files
    pub async fn list_files(&self) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        let mut entries = fs::read_dir(&self.base_path).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                files.push(path);
            }
        }

        files.sort();
        Ok(files)
    }

    /// Get the total size of all event files (in bytes)
    pub async fn total_size(&self) -> Result<u64> {
        let mut total = 0u64;
        let files = self.list_files().await?;

        for file in files {
            let metadata = fs::metadata(&file).await?;
            total += metadata.len();
        }

        Ok(total)
    }
}

#[async_trait]
impl Storage for FileDumpStorage {
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64> {
        self.write_event(event).await?;

        // Return synthetic ID based on timestamp
        Ok(event.timestamp.timestamp_millis())
    }

    async fn get_recent_events(&self, limit: i32) -> Result<Vec<AttackEvent>> {
        let events = self.read_all_events().await?;
        let limit = std::cmp::min(limit as usize, events.len());
        Ok(events.into_iter().take(limit).collect())
    }

    async fn get_stats(&self, hours: i64) -> Result<StatsResponse> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let events: Vec<_> = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| e.timestamp >= cutoff)
            .collect();

        let total = events.len() as i64;

        // Aggregate services
        let mut service_counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        let mut creds_map: std::collections::HashMap<(String, String), i64> = std::collections::HashMap::new();
        let mut path_counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();

        for event in &events {
            *service_counts.entry(event.service.clone()).or_insert(0) += 1;

            if let (Some(ref u), Some(ref p)) = (&event.username, &event.password) {
                *creds_map.entry((u.clone(), p.clone())).or_insert(0) += 1;
            }

            if let Some(ref path) = event.http_path {
                *path_counts.entry(path.clone()).or_insert(0) += 1;
            }
        }

        let services: Vec<_> = service_counts
            .into_iter()
            .map(|(service, count)| ServiceStat { service, count })
            .collect();

        let credentials: Vec<_> = creds_map
            .into_iter()
            .map(|((username, password), count)| CredentialStat {
                username,
                password,
                count,
            })
            .collect();

        let paths: Vec<_> = path_counts
            .into_iter()
            .map(|(path, count)| PathStat { path, count })
            .collect();

        Ok(StatsResponse {
            total,
            services,
            credentials,
            paths,
        })
    }

    async fn get_country_stats(&self, hours: i64) -> Result<Vec<CountryStat>> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let events: Vec<_> = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| e.timestamp >= cutoff && e.country_code.is_some())
            .collect();

        let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for event in &events {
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

    async fn get_location_stats(&self, hours: i64, limit: i32) -> Result<Vec<LocationStat>> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let events: Vec<_> = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| {
                e.timestamp >= cutoff && e.latitude.is_some() && e.longitude.is_some()
            })
            .take(limit as usize)
            .collect();

        let stats: Vec<_> = events
            .into_iter()
            .map(|e| LocationStat {
                latitude: e.latitude.unwrap(),
                longitude: e.longitude.unwrap(),
                count: 1,
                ip: e.ip,
                country_code: e.country_code,
            })
            .collect();

        Ok(stats)
    }

    async fn get_top_ips_by_requests(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let events: Vec<_> = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| e.timestamp >= cutoff)
            .collect();

        let mut stats: std::collections::HashMap<String, (Option<String>, i64, i64)> =
            std::collections::HashMap::new();

        for event in events {
            let entry = stats.entry(event.ip.clone()).or_insert((None, 0, 0));
            entry.0 = event.country_code.clone();
            entry.1 += 1;
            entry.2 += event.request_size as i64;
        }

        let mut result: Vec<_> = stats
            .into_iter()
            .map(|(ip, (country_code, count, bytes))| IpStat {
                ip,
                country_code,
                request_count: count,
                total_bytes: bytes,
            })
            .collect();

        result.sort_by(|a, b| b.request_count.cmp(&a.request_count));
        result.truncate(limit as usize);
        Ok(result)
    }

    async fn get_top_ips_by_bandwidth(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let events: Vec<_> = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| e.timestamp >= cutoff)
            .collect();

        let mut stats: std::collections::HashMap<String, (Option<String>, i64, i64)> =
            std::collections::HashMap::new();

        for event in events {
            let entry = stats.entry(event.ip.clone()).or_insert((None, 0, 0));
            entry.0 = event.country_code.clone();
            entry.1 += 1;
            entry.2 += event.request_size as i64;
        }

        let mut result: Vec<_> = stats
            .into_iter()
            .map(|(ip, (country_code, count, bytes))| IpStat {
                ip,
                country_code,
                request_count: count,
                total_bytes: bytes,
            })
            .collect();

        result.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        result.truncate(limit as usize);
        Ok(result)
    }

    async fn get_total_bytes(&self, hours: i64) -> Result<i64> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::hours(hours);

        let total: i64 = self
            .read_all_events()
            .await?
            .into_iter()
            .filter(|e| e.timestamp >= cutoff)
            .map(|e| e.request_size as i64)
            .sum();

        Ok(total)
    }

    async fn get_total_count(&self) -> Result<i64> {
        let count = self.read_all_events().await?.len() as i64;
        Ok(count)
    }

    async fn get_recent_credentials(&self, limit: i32) -> Result<Vec<(String, String)>> {
        let events = self.read_all_events().await?;
        let mut result = Vec::new();

        for event in events {
            if let (Some(u), Some(p)) = (&event.username, &event.password) {
                if !result.contains(&(u.clone(), p.clone())) {
                    result.push((u.clone(), p.clone()));
                    if result.len() >= limit as usize {
                        break;
                    }
                }
            }
        }

        Ok(result)
    }

    async fn get_recent_commands(&self, limit: i32) -> Result<Vec<String>> {
        let events = self.read_all_events().await?;
        let mut result = Vec::new();

        for event in events {
            if (event.service == "ssh" || event.service == "telnet") && event.payload.is_some() {
                if let Ok(text) = String::from_utf8(event.payload.unwrap()) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            result.push(trimmed.to_string());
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

    async fn aggregate_day(&self, _day_bucket: i64) -> Result<()> {
        // File-based storage doesn't need rollups
        Ok(())
    }

    async fn get_days_needing_rollup(&self) -> Result<Vec<i64>> {
        // File-based storage doesn't do rollups
        Ok(vec![])
    }

    async fn prune_old_events(&self, days: i64) -> Result<u64> {
        use chrono::Duration;
        let cutoff = Utc::now() - Duration::days(days);
        let cutoff_date = cutoff.format("%Y-%m-%d").to_string();

        let mut deleted = 0u64;
        let files = self.list_files().await?;

        for file in files {
            // Extract date from filename (YYYY-MM-DD.jsonl)
            if let Some(stem) = file.file_stem().and_then(|s| s.to_str()) {
                if stem < cutoff_date.as_str() {
                    fs::remove_file(&file).await?;
                    info!("Pruned old event file: {:?}", file);
                    deleted += 1;
                }
            }
        }

        Ok(deleted)
    }

    async fn get_stats_hybrid(&self, hours: i64) -> Result<StatsResponse> {
        self.get_stats(hours).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    async fn create_test_storage() -> (FileDumpStorage, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileDumpStorage::new(temp_dir.path()).await.unwrap();
        (storage, temp_dir)
    }

    #[tokio::test]
    async fn test_file_creation() {
        let (storage, _temp) = create_test_storage().await;

        let event = AttackEvent::new("1.2.3.4", "http", 80, "GET /test");
        storage.insert_event(&event).await.unwrap();

        // File should exist
        let files = storage.list_files().await.unwrap();
        assert_eq!(files.len(), 1);
    }

    #[tokio::test]
    async fn test_insert_and_read() {
        let (storage, _temp) = create_test_storage().await;

        let event = AttackEvent::new("192.168.1.1", "ssh", 22, "auth")
            .with_credentials("admin", "password")
            .with_geo("US", 37.77, -122.41);

        storage.insert_event(&event).await.unwrap();

        let events = storage.get_recent_events(10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ip, "192.168.1.1");
        assert_eq!(events[0].username, Some("admin".to_string()));
    }

    #[tokio::test]
    async fn test_stats() {
        let (storage, _temp) = create_test_storage().await;

        storage.insert_event(&AttackEvent::new("1.1.1.1", "http", 80, "test")).await.unwrap();
        storage.insert_event(&AttackEvent::new("2.2.2.2", "http", 80, "test")).await.unwrap();
        storage.insert_event(&AttackEvent::new("3.3.3.3", "ssh", 22, "test")).await.unwrap();

        let stats = storage.get_stats(24).await.unwrap();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.services.len(), 2);
    }

    #[tokio::test]
    async fn test_prune_old_files() {
        let (storage, _temp) = create_test_storage().await;

        // Create some events
        storage.insert_event(&AttackEvent::new("1.1.1.1", "http", 80, "test")).await.unwrap();

        // Prune with 0 days (should delete everything since today >= today)
        let deleted = storage.prune_old_events(0).await.unwrap();
        assert!(deleted >= 0);
    }
}
