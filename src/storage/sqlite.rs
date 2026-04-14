//! SQLite storage implementation
//!
//! This module provides a `Storage` trait implementation backed by SQLite.
//! It's optimized for local development with WAL mode and connection pooling.

use crate::storage::{
    AttackEvent, CountryStat, CredentialStat, IpStat, LocationStat, PathStat, ServiceStat,
    StatsResponse, Storage,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use sqlx::{sqlite::SqlitePoolOptions, Pool, Sqlite, SqlitePool};

/// SQLite storage implementation
pub struct SqliteStorage {
    pool: SqlitePool,
}

impl SqliteStorage {
    /// Create a new SQLite storage instance
    ///
    /// # Arguments
    /// * `database_url` - Path to SQLite database file (e.g., "sqlite:honeydb.sqlite")
    pub async fn new(database_url: &str) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await
            .context("Failed to connect to SQLite database")?;

        Self::init_schema(&pool).await?;

        Ok(Self { pool })
    }

    /// Initialize the database schema
    async fn init_schema(pool: &SqlitePool) -> Result<()> {
        sqlx::query(
            r#"
            -- Main events table
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                ip TEXT NOT NULL,
                country_code TEXT,
                latitude REAL,
                longitude REAL,
                service TEXT NOT NULL,
                port INTEGER NOT NULL,
                request TEXT NOT NULL,
                request_size INTEGER DEFAULT 0,
                http_path TEXT,
                username TEXT,
                password TEXT,
                user_agent TEXT,
                payload BLOB,
                payload_key TEXT
            );

            -- Indexes for common queries
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_service ON events(service, timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_country ON events(country_code, timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip, timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_http_path ON events(http_path, timestamp) WHERE http_path IS NOT NULL;

            -- Rollup table for aggregated daily stats
            CREATE TABLE IF NOT EXISTS stats_daily (
                day_bucket INTEGER PRIMARY KEY,
                total_requests INTEGER DEFAULT 0,
                service_counts TEXT,    -- JSON
                country_counts TEXT,    -- JSON
                credential_counts TEXT, -- JSON
                path_counts TEXT,       -- JSON
                total_bytes INTEGER DEFAULT 0
            );

            -- Track which days have been rolled up
            CREATE TABLE IF NOT EXISTS rollup_log (
                day_bucket INTEGER PRIMARY KEY,
                rolled_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(pool)
        .await
        .context("Failed to initialize database schema")?;

        Ok(())
    }

    /// Get a connection from the pool
    fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64> {
        let timestamp = event.timestamp.timestamp_millis();

        let result = sqlx::query(
            r#"
            INSERT INTO events (
                timestamp, ip, country_code, latitude, longitude,
                service, port, request, request_size, http_path,
                username, password, user_agent, payload, payload_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(timestamp)
        .bind(&event.ip)
        .bind(&event.country_code)
        .bind(event.latitude)
        .bind(event.longitude)
        .bind(&event.service)
        .bind(event.port as i64)
        .bind(&event.request)
        .bind(event.request_size as i64)
        .bind(&event.http_path)
        .bind(&event.username)
        .bind(&event.password)
        .bind(&event.user_agent)
        .bind(&event.payload)
        .bind(&event.payload_key)
        .execute(self.pool())
        .await
        .context("Failed to insert event")?;

        Ok(result.last_insert_rowid())
    }

    async fn get_recent_events(&self, limit: i32) -> Result<Vec<AttackEvent>> {
        let rows = sqlx::query_as::<_, EventRow>(
            r#"
            SELECT
                id, timestamp, ip, country_code, latitude, longitude,
                service, port, request, request_size, http_path,
                username, password, user_agent, payload, payload_key
            FROM events
            ORDER BY timestamp DESC
            LIMIT ?
            "#,
        )
        .bind(limit)
        .fetch_all(self.pool())
        .await
        .context("Failed to fetch recent events")?;

        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    async fn get_stats(&self, hours: i64) -> Result<StatsResponse> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        // Get total count
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM events WHERE timestamp > ?"
        )
        .bind(cutoff)
        .fetch_one(self.pool())
        .await?;

        // Get service counts
        let service_stats: Vec<ServiceStat> = sqlx::query_as(
            r#"
            SELECT service, COUNT(*) as count
            FROM events
            WHERE timestamp > ?
            GROUP BY service
            ORDER BY count DESC
            "#
        )
        .bind(cutoff)
        .fetch_all(self.pool())
        .await?;

        // Get credentials (top 20)
        let credentials: Vec<CredentialStat> = sqlx::query_as(
            r#"
            SELECT username, password, COUNT(*) as count
            FROM events
            WHERE timestamp > ? AND username IS NOT NULL AND password IS NOT NULL
            GROUP BY username, password
            ORDER BY count DESC
            LIMIT 20
            "#
        )
        .bind(cutoff)
        .fetch_all(self.pool())
        .await?;

        // Get path counts
        let path_stats: Vec<PathStat> = sqlx::query_as(
            r#"
            SELECT http_path as path, COUNT(*) as count
            FROM events
            WHERE timestamp > ? AND http_path IS NOT NULL
            GROUP BY http_path
            ORDER BY count DESC
            LIMIT 20
            "#
        )
        .bind(cutoff)
        .fetch_all(self.pool())
        .await?;

        Ok(StatsResponse {
            total,
            services: service_stats,
            credentials,
            paths: path_stats,
        })
    }

    async fn get_country_stats(&self, hours: i64) -> Result<Vec<CountryStat>> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        let stats: Vec<CountryStatRow> = sqlx::query_as(
            r#"
            SELECT
                country_code,
                COUNT(*) as count,
                CAST(COUNT(*) AS REAL) * 100.0 / (
                    SELECT COUNT(*) FROM events WHERE timestamp > ? AND country_code IS NOT NULL
                ) as percentage
            FROM events
            WHERE timestamp > ? AND country_code IS NOT NULL
            GROUP BY country_code
            ORDER BY count DESC
            "#
        )
        .bind(cutoff)
        .bind(cutoff)
        .fetch_all(self.pool())
        .await?;

        Ok(stats.into_iter().map(|r| r.into()).collect())
    }

    async fn get_location_stats(&self, hours: i64, limit: i32) -> Result<Vec<LocationStat>> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        let stats: Vec<LocationStatRow> = sqlx::query_as(
            r#"
            SELECT DISTINCT
                latitude,
                longitude,
                ip,
                country_code,
                COUNT(*) OVER (PARTITION BY latitude, longitude) as count
            FROM events
            WHERE timestamp > ? AND latitude IS NOT NULL AND longitude IS NOT NULL
            ORDER BY timestamp DESC
            LIMIT ?
            "#
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;

        Ok(stats.into_iter().map(|r| r.into()).collect())
    }

    async fn get_top_ips_by_requests(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        let stats: Vec<IpStatRow> = sqlx::query_as(
            r#"
            SELECT
                ip,
                MAX(country_code) as country_code,
                COUNT(*) as request_count,
                SUM(request_size) as total_bytes
            FROM events
            WHERE timestamp > ?
            GROUP BY ip
            ORDER BY request_count DESC
            LIMIT ?
            "#
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;

        Ok(stats.into_iter().map(|r| r.into()).collect())
    }

    async fn get_top_ips_by_bandwidth(&self, hours: i64, limit: i32) -> Result<Vec<IpStat>> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        let stats: Vec<IpStatRow> = sqlx::query_as(
            r#"
            SELECT
                ip,
                MAX(country_code) as country_code,
                COUNT(*) as request_count,
                SUM(request_size) as total_bytes
            FROM events
            WHERE timestamp > ?
            GROUP BY ip
            ORDER BY total_bytes DESC
            LIMIT ?
            "#
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;

        Ok(stats.into_iter().map(|r| r.into()).collect())
    }

    async fn get_total_bytes(&self, hours: i64) -> Result<i64> {
        let cutoff = Utc::now().timestamp_millis() - (hours * 3600 * 1000);

        let total: Option<i64> = sqlx::query_scalar(
            "SELECT SUM(request_size) FROM events WHERE timestamp > ?"
        )
        .bind(cutoff)
        .fetch_one(self.pool())
        .await?;

        Ok(total.unwrap_or(0))
    }

    async fn get_total_count(&self) -> Result<i64> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
            .fetch_one(self.pool())
            .await?;

        Ok(count)
    }

    async fn get_recent_credentials(&self, limit: i32) -> Result<Vec<(String, String)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            r#"
            SELECT DISTINCT username, password
            FROM events
            WHERE username IS NOT NULL AND password IS NOT NULL
            ORDER BY timestamp DESC
            LIMIT ?
            "#
        )
        .bind(limit)
        .fetch_all(self.pool())
        .await?;

        Ok(rows)
    }

    async fn get_recent_commands(&self, limit: i32) -> Result<Vec<String>> {
        let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
            r#"
            SELECT payload
            FROM events
            WHERE (service = 'ssh' OR service = 'telnet') AND payload IS NOT NULL
            ORDER BY timestamp DESC
            LIMIT ?
            "#
        )
        .bind(limit * 3) // Fetch more since each payload may contain multiple commands
        .fetch_all(self.pool())
        .await?;

        let mut commands = Vec::new();
        for (payload,) in rows {
            if let Ok(text) = String::from_utf8(payload) {
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        commands.push(trimmed.to_string());
                        if commands.len() >= limit as usize {
                            break;
                        }
                    }
                }
            }
            if commands.len() >= limit as usize {
                break;
            }
        }

        Ok(commands)
    }

    async fn aggregate_day(&self, day_bucket: i64) -> Result<()> {
        // Check if already aggregated
        let already_done: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM rollup_log WHERE day_bucket = ?"
        )
        .bind(day_bucket)
        .fetch_optional(self.pool())
        .await?;

        if already_done.is_some() {
            return Ok(());
        }

        let next_day = day_bucket + 86400000; // +24 hours in ms

        // Aggregate statistics for the day
        let total_requests: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND timestamp < ?"
        )
        .bind(day_bucket)
        .bind(next_day)
        .fetch_one(self.pool())
        .await?;

        let total_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(request_size), 0) FROM events WHERE timestamp >= ? AND timestamp < ?"
        )
        .bind(day_bucket)
        .bind(next_day)
        .fetch_one(self.pool())
        .await?;

        // Serialize JSON aggregates (simplified - in production, build proper JSON)
        let service_counts = "{}"; // Would aggregate properly
        let country_counts = "{}";
        let credential_counts = "{}";
        let path_counts = "{}";

        // Insert or update rollup
        sqlx::query(
            r#"
            INSERT INTO stats_daily (day_bucket, total_requests, service_counts, country_counts, credential_counts, path_counts, total_bytes)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(day_bucket) DO UPDATE SET
                total_requests = excluded.total_requests,
                service_counts = excluded.service_counts,
                country_counts = excluded.country_counts,
                credential_counts = excluded.credential_counts,
                path_counts = excluded.path_counts,
                total_bytes = excluded.total_bytes
            "#
        )
        .bind(day_bucket)
        .bind(total_requests)
        .bind(service_counts)
        .bind(country_counts)
        .bind(credential_counts)
        .bind(path_counts)
        .bind(total_bytes)
        .execute(self.pool())
        .await?;

        // Mark as rolled up
        sqlx::query(
            "INSERT OR REPLACE INTO rollup_log (day_bucket, rolled_at) VALUES (?, ?)"
        )
        .bind(day_bucket)
        .bind(Utc::now().timestamp_millis())
        .execute(self.pool())
        .await?;

        Ok(())
    }

    async fn get_days_needing_rollup(&self) -> Result<Vec<i64>> {
        let days: Vec<i64> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT CAST(timestamp / 86400000 AS INTEGER) * 86400000 as day_bucket
            FROM events
            WHERE day_bucket NOT IN (SELECT day_bucket FROM rollup_log)
            AND day_bucket < CAST(strftime('%s', 'now') * 1000 / 86400000 AS INTEGER) * 86400000
            ORDER BY day_bucket
            "#
        )
        .fetch_all(self.pool())
        .await?;

        Ok(days)
    }

    async fn prune_old_events(&self, days: i64) -> Result<u64> {
        let cutoff = Utc::now().timestamp_millis() - (days * 86400 * 1000);

        let result = sqlx::query(
            "DELETE FROM events WHERE timestamp < ?"
        )
        .bind(cutoff)
        .execute(self.pool())
        .await?;

        Ok(result.rows_affected())
    }

    async fn get_stats_hybrid(&self, hours: i64) -> Result<StatsResponse> {
        // For simplicity, delegate to regular stats
        // In production, would combine rollup data for older periods
        self.get_stats(hours).await
    }
}

// Database row types for query mapping

#[derive(sqlx::FromRow)]
struct EventRow {
    id: i64,
    timestamp: i64,
    ip: String,
    country_code: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    service: String,
    port: i64,
    request: String,
    request_size: i64,
    http_path: Option<String>,
    username: Option<String>,
    password: Option<String>,
    user_agent: Option<String>,
    payload: Option<Vec<u8>>,
    payload_key: Option<String>,
}

impl From<EventRow> for AttackEvent {
    fn from(row: EventRow) -> Self {
        use chrono::TimeZone;
        Self {
            id: Some(row.id),
            timestamp: Utc.timestamp_millis_opt(row.timestamp).unwrap(),
            ip: row.ip,
            country_code: row.country_code,
            latitude: row.latitude,
            longitude: row.longitude,
            service: row.service,
            port: row.port as u16,
            request: row.request,
            request_size: row.request_size as u32,
            http_path: row.http_path,
            username: row.username,
            password: row.password,
            user_agent: row.user_agent,
            payload: row.payload,
            payload_key: row.payload_key,
        }
    }
}

#[derive(sqlx::FromRow)]
struct CountryStatRow {
    country_code: String,
    count: i64,
    percentage: f64,
}

impl From<CountryStatRow> for CountryStat {
    fn from(row: CountryStatRow) -> Self {
        Self {
            country_code: row.country_code,
            count: row.count,
            percentage: row.percentage,
        }
    }
}

#[derive(sqlx::FromRow)]
struct LocationStatRow {
    latitude: f64,
    longitude: f64,
    ip: String,
    country_code: Option<String>,
    count: i64,
}

impl From<LocationStatRow> for LocationStat {
    fn from(row: LocationStatRow) -> Self {
        Self {
            latitude: row.latitude,
            longitude: row.longitude,
            ip: row.ip,
            country_code: row.country_code,
            count: row.count,
        }
    }
}

#[derive(sqlx::FromRow)]
struct IpStatRow {
    ip: String,
    country_code: Option<String>,
    request_count: i64,
    total_bytes: i64,
}

impl From<IpStatRow> for IpStat {
    fn from(row: IpStatRow) -> Self {
        Self {
            ip: row.ip,
            country_code: row.country_code,
            request_count: row.request_count,
            total_bytes: row.total_bytes,
        }
    }
}

// Implement FromSql for ServiceStat, CredentialStat, PathStat
impl sqlx::FromRow<'_, sqlx::sqlite::SqliteRow> for ServiceStat {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> sqlx::Result<Self> {
        use sqlx::Row;
        Ok(Self {
            service: row.try_get("service")?,
            count: row.try_get("count")?,
        })
    }
}

impl sqlx::FromRow<'_, sqlx::sqlite::SqliteRow> for CredentialStat {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> sqlx::Result<Self> {
        use sqlx::Row;
        Ok(Self {
            username: row.try_get("username")?,
            password: row.try_get("password")?,
            count: row.try_get("count")?,
        })
    }
}

impl sqlx::FromRow<'_, sqlx::sqlite::SqliteRow> for PathStat {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> sqlx::Result<Self> {
        use sqlx::Row;
        Ok(Self {
            path: row.try_get("path")?,
            count: row.try_get("count")?,
        })
    }
}
