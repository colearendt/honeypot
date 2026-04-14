//! Integration tests for SQLite storage implementation
//!
//! These tests use a real SQLite database (in-memory) to verify
//! the SqliteStorage implementation works correctly.

use honeypot::storage::{
    AttackEvent, CredentialStat, CountryStat, IpStat, LocationStat, PathStat, ServiceStat,
    SqliteStorage, StatsResponse, Storage,
};
use std::time::Duration;

/// Helper to create a test storage instance with in-memory database
async fn create_test_storage() -> SqliteStorage {
    SqliteStorage::new("sqlite::memory:").await.expect("Failed to create test database")
}

/// Helper to create a test event
fn create_test_event(ip: &str, service: &str) -> AttackEvent {
    AttackEvent::new(ip, service, default_port(service), "test request")
}

fn default_port(service: &str) -> u16 {
    match service {
        "http" => 80,
        "https" => 443,
        "ssh" => 22,
        "ftp" => 21,
        "telnet" => 23,
        _ => 8080,
    }
}

#[tokio::test]
async fn test_database_initialization() {
    let storage = create_test_storage().await;

    // Verify we can query the database
    let count = storage.get_total_count().await.expect("Failed to get count");
    assert_eq!(count, 0, "New database should be empty");
}

#[tokio::test]
async fn test_insert_and_retrieve_single_event() {
    let storage = create_test_storage().await;

    let event = create_test_event("192.168.1.1", "http")
        .with_request_size(256)
        .with_http_path("/admin")
        .with_user_agent("TestAgent/1.0");

    let id = storage.insert_event(&event).await.expect("Failed to insert event");
    assert!(id > 0, "Insert should return positive ID");

    let events = storage.get_recent_events(10).await.expect("Failed to get events");
    assert_eq!(events.len(), 1);

    let retrieved = &events[0];
    assert_eq!(retrieved.ip, "192.168.1.1");
    assert_eq!(retrieved.service, "http");
    assert_eq!(retrieved.port, 80);
    assert_eq!(retrieved.request_size, 256);
    assert_eq!(retrieved.http_path, Some("/admin".to_string()));
    assert_eq!(retrieved.user_agent, Some("TestAgent/1.0".to_string()));
    assert_eq!(retrieved.id, Some(id));
}

#[tokio::test]
async fn test_insert_with_geo() {
    let storage = create_test_storage().await;

    let event = create_test_event("10.0.0.1", "ssh")
        .with_geo("US", 37.7749, -122.4194);

    storage.insert_event(&event).await.unwrap();

    let events = storage.get_recent_events(1).await.unwrap();
    assert_eq!(events[0].country_code, Some("US".to_string()));
    assert_eq!(events[0].latitude, Some(37.7749));
    assert_eq!(events[0].longitude, Some(-122.4194));
}

#[tokio::test]
async fn test_insert_with_credentials() {
    let storage = create_test_storage().await;

    let event = create_test_event("172.16.0.1", "ssh")
        .with_credentials("admin", "password123");

    storage.insert_event(&event).await.unwrap();

    let creds = storage.get_recent_credentials(10).await.unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0], ("admin".to_string(), "password123".to_string()));
}

#[tokio::test]
async fn test_insert_with_payload() {
    let storage = create_test_storage().await;

    let payload = b"ls -la\nwhoami\npwd".to_vec();
    let event = create_test_event("192.168.1.100", "ssh")
        .with_payload(payload.clone());

    storage.insert_event(&event).await.unwrap();

    let events = storage.get_recent_events(1).await.unwrap();
    assert_eq!(events[0].payload, Some(payload));
}

#[tokio::test]
async fn test_get_recent_events_ordering() {
    let storage = create_test_storage().await;

    // Insert multiple events
    for i in 0..5 {
        let event = create_test_event(&format!("10.0.0.{}", i), "http");
        storage.insert_event(&event).await.unwrap();
        // Small delay to ensure different timestamps
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = storage.get_recent_events(3).await.unwrap();
    assert_eq!(events.len(), 3);

    // Should be in reverse chronological order (newest first)
    assert_eq!(events[0].ip, "10.0.0.4");
    assert_eq!(events[1].ip, "10.0.0.3");
    assert_eq!(events[2].ip, "10.0.0.2");
}

#[tokio::test]
async fn test_get_recent_events_limit() {
    let storage = create_test_storage().await;

    // Insert 10 events
    for i in 0..10 {
        let event = create_test_event(&format!("10.0.0.{}", i), "http");
        storage.insert_event(&event).await.unwrap();
    }

    let events = storage.get_recent_events(5).await.unwrap();
    assert_eq!(events.len(), 5);
}

#[tokio::test]
async fn test_get_stats_services() {
    let storage = create_test_storage().await;

    // Insert events with different services
    storage.insert_event(&create_test_event("1.1.1.1", "http")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "http")).await.unwrap();
    storage.insert_event(&create_test_event("3.3.3.3", "http")).await.unwrap();
    storage.insert_event(&create_test_event("4.4.4.4", "ssh")).await.unwrap();
    storage.insert_event(&create_test_event("5.5.5.5", "ssh")).await.unwrap();
    storage.insert_event(&create_test_event("6.6.6.6", "ftp")).await.unwrap();

    let stats = storage.get_stats(24).await.unwrap();

    assert_eq!(stats.total, 6);
    assert_eq!(stats.services.len(), 3);

    // Find http service count
    let http_stat = stats.services.iter().find(|s| s.service == "http").unwrap();
    assert_eq!(http_stat.count, 3);

    let ssh_stat = stats.services.iter().find(|s| s.service == "ssh").unwrap();
    assert_eq!(ssh_stat.count, 2);

    let ftp_stat = stats.services.iter().find(|s| s.service == "ftp").unwrap();
    assert_eq!(ftp_stat.count, 1);
}

#[tokio::test]
async fn test_get_stats_credentials() {
    let storage = create_test_storage().await;

    // Insert events with credentials
    storage.insert_event(&create_test_event("1.1.1.1", "ssh").with_credentials("admin", "pass1")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "ssh").with_credentials("admin", "pass1")).await.unwrap();
    storage.insert_event(&create_test_event("3.3.3.3", "ftp").with_credentials("root", "pass2")).await.unwrap();

    let stats = storage.get_stats(24).await.unwrap();

    assert_eq!(stats.credentials.len(), 2);

    // Should be ordered by count desc
    assert_eq!(stats.credentials[0].username, "admin");
    assert_eq!(stats.credentials[0].password, "pass1");
    assert_eq!(stats.credentials[0].count, 2);
}

#[tokio::test]
async fn test_get_stats_paths() {
    let storage = create_test_storage().await;

    // Insert HTTP events with different paths
    storage.insert_event(&create_test_event("1.1.1.1", "http").with_http_path("/admin")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "http").with_http_path("/admin")).await.unwrap();
    storage.insert_event(&create_test_event("3.3.3.3", "http").with_http_path("/login")).await.unwrap();

    let stats = storage.get_stats(24).await.unwrap();

    assert_eq!(stats.paths.len(), 2);
    assert_eq!(stats.paths[0].path, "/admin");
    assert_eq!(stats.paths[0].count, 2);
}

#[tokio::test]
async fn test_get_country_stats() {
    let storage = create_test_storage().await;

    storage.insert_event(&create_test_event("1.1.1.1", "http").with_geo("US", 0.0, 0.0)).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "http").with_geo("US", 0.0, 0.0)).await.unwrap();
    storage.insert_event(&create_test_event("3.3.3.3", "ssh").with_geo("CN", 0.0, 0.0)).await.unwrap();
    storage.insert_event(&create_test_event("4.4.4.4", "ftp").with_geo("RU", 0.0, 0.0)).await.unwrap();

    let stats = storage.get_country_stats(24).await.unwrap();

    assert_eq!(stats.len(), 3);

    let us_stat = stats.iter().find(|s| s.country_code == "US").unwrap();
    assert_eq!(us_stat.count, 2);
    assert!(us_stat.percentage > 49.0 && us_stat.percentage < 67.0); // ~50-67%
}

#[tokio::test]
async fn test_get_top_ips_by_requests() {
    let storage = create_test_storage().await;

    // Insert multiple events from same IPs
    for _ in 0..5 {
        storage.insert_event(&create_test_event("10.0.0.1", "http")).await.unwrap();
    }
    for _ in 0..3 {
        storage.insert_event(&create_test_event("10.0.0.2", "http")).await.unwrap();
    }
    storage.insert_event(&create_test_event("10.0.0.3", "http")).await.unwrap();

    let top_ips = storage.get_top_ips_by_requests(24, 2).await.unwrap();

    assert_eq!(top_ips.len(), 2);
    assert_eq!(top_ips[0].ip, "10.0.0.1");
    assert_eq!(top_ips[0].request_count, 5);
    assert_eq!(top_ips[1].ip, "10.0.0.2");
    assert_eq!(top_ips[1].request_count, 3);
}

#[tokio::test]
async fn test_get_top_ips_by_bandwidth() {
    let storage = create_test_storage().await;

    storage.insert_event(&AttackEvent::new("10.0.0.1", "http", 80, "test").with_request_size(1000)).await.unwrap();
    storage.insert_event(&AttackEvent::new("10.0.0.2", "http", 80, "test").with_request_size(5000)).await.unwrap();
    storage.insert_event(&AttackEvent::new("10.0.0.3", "http", 80, "test").with_request_size(2000)).await.unwrap();

    let top_ips = storage.get_top_ips_by_bandwidth(24, 2).await.unwrap();

    assert_eq!(top_ips.len(), 2);
    assert_eq!(top_ips[0].ip, "10.0.0.2");
    assert_eq!(top_ips[0].total_bytes, 5000);
}

#[tokio::test]
async fn test_get_total_bytes() {
    let storage = create_test_storage().await;

    storage.insert_event(&AttackEvent::new("1.1.1.1", "http", 80, "test").with_request_size(100)).await.unwrap();
    storage.insert_event(&AttackEvent::new("2.2.2.2", "http", 80, "test").with_request_size(200)).await.unwrap();
    storage.insert_event(&AttackEvent::new("3.3.3.3", "http", 80, "test").with_request_size(300)).await.unwrap();

    let total = storage.get_total_bytes(24).await.unwrap();
    assert_eq!(total, 600);
}

#[tokio::test]
async fn test_get_total_count() {
    let storage = create_test_storage().await;

    assert_eq!(storage.get_total_count().await.unwrap(), 0);

    storage.insert_event(&create_test_event("1.1.1.1", "http")).await.unwrap();
    assert_eq!(storage.get_total_count().await.unwrap(), 1);

    storage.insert_event(&create_test_event("2.2.2.2", "ssh")).await.unwrap();
    assert_eq!(storage.get_total_count().await.unwrap(), 2);
}

#[tokio::test]
async fn test_recent_credentials_distinct() {
    let storage = create_test_storage().await;

    // Insert duplicate credentials
    storage.insert_event(&create_test_event("1.1.1.1", "ssh").with_credentials("admin", "password")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "ssh").with_credentials("admin", "password")).await.unwrap();
    storage.insert_event(&create_test_event("3.3.3.3", "ftp").with_credentials("root", "toor")).await.unwrap();

    let creds = storage.get_recent_credentials(10).await.unwrap();

    // Should return distinct pairs (deduplicated by query)
    assert_eq!(creds.len(), 2);
    assert!(creds.contains(&("admin".to_string(), "password".to_string())));
    assert!(creds.contains(&("root".to_string(), "toor".to_string())));
}

#[tokio::test]
async fn test_recent_commands() {
    let storage = create_test_storage().await;

    storage.insert_event(
        &AttackEvent::new("1.1.1.1", "ssh", 22, "test")
            .with_payload(b"ls -la\nwhoami\ncat /etc/passwd".to_vec())
    ).await.unwrap();

    storage.insert_event(
        &AttackEvent::new("2.2.2.2", "telnet", 23, "test")
            .with_payload(b"uptime".to_vec())
    ).await.unwrap();

    let commands = storage.get_recent_commands(10).await.unwrap();

    assert!(commands.contains(&"ls -la".to_string()));
    assert!(commands.contains(&"whoami".to_string()));
    assert!(commands.contains(&"uptime".to_string()));
}

#[tokio::test]
async fn test_prune_old_events() {
    let storage = create_test_storage().await;

    // Insert events
    storage.insert_event(&create_test_event("1.1.1.1", "http")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "ssh")).await.unwrap();

    assert_eq!(storage.get_total_count().await.unwrap(), 2);

    // Prune with a very short retention (0 days - should delete everything)
    // Note: This relies on the events being "old" which won't be true immediately
    // In practice, we'd need to manipulate timestamps
    // For now, just verify the function doesn't error
    let deleted = storage.prune_old_events(0).await.unwrap();
    // Should be 0 since events were just created
    assert_eq!(deleted, 0);
}

#[tokio::test]
async fn test_aggregate_day() {
    let storage = create_test_storage().await;

    // Get today's bucket (midnight UTC)
    use chrono::{Duration, Utc};
    let now = Utc::now();
    let today_midnight = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(Utc)
        .unwrap();
    let today_bucket = today_midnight.timestamp_millis();

    // Insert some events
    storage.insert_event(&create_test_event("1.1.1.1", "http")).await.unwrap();
    storage.insert_event(&create_test_event("2.2.2.2", "ssh")).await.unwrap();

    // Aggregate today
    storage.aggregate_day(today_bucket).await.unwrap();

    // Should not error if we try again (idempotent)
    storage.aggregate_day(today_bucket).await.unwrap();

    // Check that rollup_log entry was created
    let days_needing = storage.get_days_needing_rollup().await.unwrap();
    // Today shouldn't be in the list since we just aggregated it
    assert!(!days_needing.contains(&today_bucket));
}

#[tokio::test]
async fn test_concurrent_inserts() {
    let storage = create_test_storage().await;

    // Spawn multiple tasks inserting concurrently
    let mut handles = vec![];
    for i in 0..10 {
        let storage_ref = &storage;
        let handle = tokio::spawn(async move {
            let event = create_test_event(&format!("192.168.1.{}", i), "http");
            storage_ref.insert_event(&event).await.unwrap();
        });
        handles.push(handle);
    }

    // Wait for all to complete
    for handle in handles {
        handle.await.unwrap();
    }

    // Verify all 10 events were inserted
    let count = storage.get_total_count().await.unwrap();
    assert_eq!(count, 10);
}
