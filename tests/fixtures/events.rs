//! Test fixtures for attack events

use honeypot::storage::AttackEvent;

/// Create a basic test event with minimal fields
pub fn basic_event() -> AttackEvent {
    AttackEvent::new("192.168.1.1", "http", 80, "GET /test HTTP/1.1")
}

/// Create an HTTP event with full details
pub fn http_event(path: &str) -> AttackEvent {
    AttackEvent::new("10.0.0.1", "http", 80, &format!("GET {} HTTP/1.1", path))
        .with_http_path(path)
        .with_request_size(256)
        .with_user_agent("Mozilla/5.0 Test")
        .with_geo("US", 37.7749, -122.4194)
}

/// Create an SSH event with credentials
pub fn ssh_event_with_credentials(username: &str, password: &str) -> AttackEvent {
    AttackEvent::new(
        "192.168.1.100",
        "ssh",
        22,
        &format!("SSH auth: {}@192.168.1.100", username),
    )
    .with_credentials(username, password)
    .with_request_size(512)
    .with_geo("CN", 35.0, 105.0)
}

/// Create an SSH event with command payload
pub fn ssh_event_with_commands(commands: &[&str]) -> AttackEvent {
    let payload = commands.join("\n").into_bytes();
    AttackEvent::new("10.0.0.50", "ssh", 22, "SSH shell session")
        .with_payload(payload)
        .with_request_size(1024)
        .with_geo("RU", 55.7558, 37.6173)
}

/// Create an FTP event
pub fn ftp_event(username: &str, password: &str) -> AttackEvent {
    AttackEvent::new(
        "172.16.0.5",
        "ftp",
        21,
        &format!("FTP login: {} from 172.16.0.5", username),
    )
    .with_credentials(username, password)
    .with_request_size(128)
    .with_geo("DE", 51.1657, 10.4515)
}

/// Create a Telnet event
pub fn telnet_event(username: &str, password: &str) -> AttackEvent {
    AttackEvent::new(
        "192.168.0.1",
        "telnet",
        23,
        &format!("Telnet login: {} from 192.168.0.1", username),
    )
    .with_credentials(username, password)
    .with_request_size(256)
    .with_geo("BR", -14.2350, -51.9253)
}

/// Create a batch of events for bulk testing
pub fn event_batch(count: usize) -> Vec<AttackEvent> {
    let services = ["http", "ssh", "ftp", "telnet"];
    let countries = [
        ("US", 37.7749, -122.4194),
        ("CN", 35.0, 105.0),
        ("RU", 55.7558, 37.6173),
        ("DE", 51.1657, 10.4515),
        ("BR", -14.2350, -51.9253),
    ];

    (0..count)
        .map(|i| {
            let service = services[i % services.len()];
            let (country, lat, lon) = countries[i % countries.len()];
            let ip = format!("192.168.{}. {}", i / 256, i % 256);

            AttackEvent::new(
                &ip,
                service,
                default_port(service),
                &format!("Test request {}", i),
            )
            .with_geo(country, lat, lon)
            .with_request_size((i * 100) as u32)
        })
        .collect()
}

/// Get default port for a service
fn default_port(service: &str) -> u16 {
    match service {
        "http" => 80,
        "https" => 443,
        "ssh" => 22,
        "ftp" => 21,
        "telnet" => 23,
        "smtp" => 25,
        "mysql" => 3306,
        _ => 8080,
    }
}

/// Create events with specific timestamps for testing time-based queries
pub fn events_with_timestamps() -> Vec<AttackEvent> {
    use chrono::{Duration, Utc};

    vec![
        AttackEvent::new("1.1.1.1", "http", 80, "Recent request"),
        AttackEvent::new("2.2.2.2", "ssh", 22, "Hour old request")
            .with_timestamp(Utc::now() - Duration::hours(1)),
        AttackEvent::new("3.3.3.3", "ftp", 21, "Day old request")
            .with_timestamp(Utc::now() - Duration::hours(25)),
        AttackEvent::new("4.4.4.4", "telnet", 23, "Week old request")
            .with_timestamp(Utc::now() - Duration::days(7)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_event() {
        let event = basic_event();
        assert_eq!(event.ip, "192.168.1.1");
        assert_eq!(event.service, "http");
    }

    #[test]
    fn test_http_event() {
        let event = http_event("/admin");
        assert_eq!(event.http_path, Some("/admin".to_string()));
        assert!(event.user_agent.is_some());
    }

    #[test]
    fn test_ssh_event_with_credentials() {
        let event = ssh_event_with_credentials("root", "password123");
        assert_eq!(event.username, Some("root".to_string()));
        assert_eq!(event.password, Some("password123".to_string()));
    }

    #[test]
    fn test_event_batch() {
        let batch = event_batch(10);
        assert_eq!(batch.len(), 10);

        // Check that we have variety
        let services: std::collections::HashSet<_> =
            batch.iter().map(|e| e.service.clone()).collect();
        assert!(services.len() > 1);
    }
}
