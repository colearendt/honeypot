//! Honeypot - A modern network honeypot with real-time dashboard
//!
//! Captures attacks on 128 TCP ports and displays them with:
//! - Live attack map with GeoIP
//! - Protocol emulation (SSH, FTP, Telnet, etc.)
//! - Payload collection and analysis

mod config;
mod db;
mod events;
mod geoip;
mod handlers;
mod storage;
mod web;

use anyhow::Result;
use std::sync::Arc;
use tracing::{info, Level};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{ConfigProvider, EnvConfig};
use crate::storage::{NullStorage, SqliteStorage, Storage};

#[tokio::main]
async fn main() -> Result<()> {
    // Load .env file if present (before any other initialization)
    let _ = dotenvy::dotenv();

    // Initialize logging based on LOG_FORMAT env var
    let log_format = std::env::var("LOG_FORMAT").unwrap_or_default();
    if log_format == "gcp" {
        tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::INFO)
            .with(tracing_stackdriver::layer())
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(Level::INFO)
            .init();
    }

    info!("Starting Honeypot...");

    // Load configuration
    let config = config::Config::load()?;
    info!("Configuration loaded");

    // Load storage configuration
    let env_config = EnvConfig::new();
    let storage_backend = env_config.storage_backend();
    info!("Storage backend: {}", storage_backend);

    // Create storage based on configuration
    let storage: Arc<dyn Storage> = if !env_config.storage_enabled() {
        info!("Storage disabled (master switch) - using NullStorage");
        Arc::new(NullStorage::new())
    } else {
        match storage_backend.as_str() {
            "null" | "blackhole" => {
                info!("Using NullStorage - events will be logged but not persisted");
                Arc::new(NullStorage::new())
            }
            "file" => {
                let path = env_config.storage_path();
                info!("Using FileDumpStorage at: {}", path);
                Arc::new(storage::FileDumpStorage::new(&path).await?)
            }
            "sqlite" | _ => {
                info!("Using SqliteStorage");
                Arc::new(SqliteStorage::new("sqlite:honeydb.sqlite").await?)
            }
        }
    };

    // Initialize GeoIP
    let geoip = Arc::new(geoip::GeoIp::new(&config.geoip.database));
    if geoip.is_available() {
        info!("GeoIP enabled");
    } else {
        info!("GeoIP disabled (database not found)");
    }

    // Create event bus for broadcasting attacks
    let (event_tx, _) = tokio::sync::broadcast::channel(1000);
    let event_bus = events::EventBus::new(event_tx.clone());

    // Clone for handlers
    let handler_config = config.clone();
    let handler_event_bus = event_bus.clone();
    let handler_storage = storage.clone();
    let handler_geoip = geoip.clone();

    // Start protocol handlers in background
    tokio::spawn(async move {
        if let Err(e) = handlers::start_all(&handler_config, handler_event_bus, handler_storage, handler_geoip).await {
            tracing::error!("Failed to start handlers: {}", e);
        }
    });
    info!("Protocol handlers starting...");

    // Start web server (blocking)
    web::start_server(&config, event_bus, storage, geoip).await?;

    Ok(())
}
