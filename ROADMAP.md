# Honeypot Cloudflare Workers Migration Roadmap

**Goal:** Migrate the honeypot to a modular, Cloudflare-native architecture while maintaining (or improving) existing functionality.

**Key Constraints:**
- Workers cannot do raw TCP sockets or ICMP
- Workers are request-scoped (no long-running processes)
- D1 has query limits (check current pricing tiers)
- Must design for cost efficiency

**Architecture Vision:**
```
┌─────────────────────────────────────────────────────────────────┐
│                      Cloudflare Edge                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   Workers    │  │    D1        │  │        R2            │  │
│  │  (HTTP/API)  │◀─┤ (Events DB)  │  │  (Payload Storage)   │  │
│  └──────┬───────┘  └──────────────┘  └──────────────────────┘  │
│         │                                                       │
│  ┌──────▼───────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │  Durable     │  │    KV        │  │  Analytics Engine    │  │
│  │  Objects     │  │  (Config)    │  │  (Metrics)           │  │
│  │ (Real-time)  │  │              │  │                      │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              │               │               │
┌─────────────▼─────┐  ┌──────▼──────┐  ┌─────▼──────┐
│  TCP Bridge (VPS) │  │  Webhooks   │  │   Alerts   │
│  (Optional)       │  │             │  │            │
└───────────────────┘  └─────────────┘  └────────────┘
```

---

## Phase 1: Foundation & Storage Architecture (Weeks 1-2)

**Status:** IN PROGRESS

**Current Focus:** Storage abstraction layer with TDD approach

### 1.1 Create Storage Abstraction Layer ✅
**Goal:** Design a storage adapter pattern that works with both SQLite (current) and D1 (Cloudflare).

**Tasks:**
- [x] Create `src/storage/mod.rs` with trait definition
  - **Completed:** 2025-04-13
  - **Notes:** Full trait with all CRUD operations, comprehensive doc comments
  - **Tests:** Mock storage implementation validates trait contract
  
- [x] Implement `SqliteStorage` (current behavior, for local dev)
  - **Completed:** 2025-04-13
  - **Notes:** Full implementation with connection pooling, WAL mode
  - **Tests:** Comprehensive integration tests (20+ test cases)

- [x] Implement `NullStorage` - Cost-free mode
  - **Completed:** 2025-04-13
  - **Notes:** Logs events but doesn't persist them. Perfect for testing!
  - **Tests:** 4 test cases covering insert, credentials, aggregation

- [x] Implement `FileDumpStorage` - Cheap file logging
  - **Completed:** 2025-04-13
  - **Notes:** JSON Lines format, daily rotation, easy to analyze
  - **Tests:** 4 test cases covering file creation, read, stats, pruning
  
- [ ] Implement `D1Storage` using `worker::D1Database`
  - **Status:** PENDING
  - **Blocked by:** Need to add `worker` crate dependency
  - **Notes:** Will be gated behind `cloudflare` feature flag
  
- [ ] Implement `HybridStorage` (D1 for hot data, R2 for archived payloads)
  - **Status:** PENDING
  - **Depends on:** D1Storage implementation
  
- [ ] Implement `DurableObjectSqliteStorage` (SQLite in Durable Objects)
  - **Status:** PENDING
  - **Notes:** Great for sharding, reduces D1 costs

**TDD Approach Applied:**
1. ✅ Wrote mock storage tests first (trait validation)
2. ✅ Wrote SQLite integration tests before implementation
3. ✅ Implemented SqliteStorage to pass tests
4. ✅ All tests passing (20+ test cases)
5. 📋 Next: D1Storage tests → D1Storage implementation

**Storage Options Comparison:**

| Storage Type | Best For | Pros | Cons |
|--------------|----------|------|------|
| **SQLite** | Local dev, single-node | Fast, simple, zero config | Single writer, no horizontal scaling |
| **D1** | Global edge, shared data | Queryable SQL, globally available | Query limits, latency, costs at scale |
| **Durable Object SQLite** | Partitioned data, high write | Per-object SQLite, no D1 limits | Query across objects requires coordination |
| **Hybrid** | Production, cost optimization | Best of both worlds | More complex |

**SQLite in Durable Objects Pattern:**
Each Durable Object instance gets its own SQLite database (up to 1GB per DO). Great for:
- Sharding by time bucket (e.g., one DO per day of events)
- Sharding by IP range or geography
- Local write buffering before D1 batch insert
- Reducing D1 query costs

**Example:**
```rust
#[durable_object]
pub struct EventShard {
    state: State,
    sqlite: SqliteStorage, // Uses DO's built-in SQLite
}

// Query pattern: EventsRouter DO maps time ranges to shard DOs
```

**Cost Considerations:**
- D1: First 5M rows read/day free, then $1 per 25M rows
- D1: First 100K rows written/day free, then $1 per 500K rows
- R2: $0.015/GB/month, no egress fees
- Design for D1 read efficiency (use covering indexes, rollups)

### 1.2 Schema Design for D1
**Goal:** Optimize schema for D1's characteristics.

**Schema:**
```sql
-- Main events table (hot data, 7-30 days)
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,  -- Unix ms
    ip TEXT NOT NULL,
    country_code TEXT,
    latitude REAL,
    longitude REAL,
    service TEXT NOT NULL,
    port INTEGER,
    request TEXT,           -- Limited size, first 1KB
    request_size INTEGER,
    http_path TEXT,
    username TEXT,
    password TEXT,
    user_agent TEXT,
    payload_key TEXT,       -- R2 key for full payload
    INDEX idx_timestamp (timestamp),
    INDEX idx_service (service, timestamp),
    INDEX idx_country (country_code, timestamp),
    INDEX idx_ip (ip, timestamp)
);

-- Rollup table (aggregated stats)
CREATE TABLE stats_daily (
    day_bucket INTEGER PRIMARY KEY,
    total_requests INTEGER,
    service_counts TEXT,    -- JSON
    country_counts TEXT,    -- JSON
    credential_counts TEXT, -- JSON
    path_counts TEXT,       -- JSON
    total_bytes INTEGER
);

-- Configuration table (feature flags, settings)
CREATE TABLE config (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at INTEGER
);
```

### 1.3 Payload Storage Strategy
**Goal:** Store large payloads cost-effectively.

**Implementation:**
- Payloads > 1KB: Store in R2 with key format: `payloads/{year}/{month}/{day}/{uuid}.bin`
- Metadata in D1 with `payload_key` reference
- Compression: gzip payloads before R2 upload
- Retention: R2 lifecycle rules to delete after 90 days

**Cost:** R2 is significantly cheaper than D1 for large blobs.

### 1.4 Configuration System
**Goal:** Support both environment variables and KV-based config.

**Tasks:**
- [ ] Create `src/config/cloudflare.rs`
- [ ] Implement `ConfigProvider` trait:
  ```rust
  pub trait ConfigProvider {
      fn get(&self, key: &str) -> Option<String>;
      fn get_bool(&self, key: &str) -> bool;
      fn get_u16(&self, key: &str) -> Option<u16>;
  }
  ```
- [ ] Implement `EnvConfig` (for local dev)
- [ ] Implement `KVConfig` (for Cloudflare)
- [ ] Support feature flags:
  - `honeypot_http_enabled` (bool)
  - `honeypot_ports` (comma-separated, for future TCP bridge)
  - `retention_days` (int)
  - `rollup_enabled` (bool)
  - `webhook_url` (string)
  - `alert_threshold` (int)

---

## Phase 2: HTTP Honeypot & Dashboard (Weeks 3-4) ✅ IN PROGRESS

**Status:** Active development - Workers-native implementation

### 2.1 Workers Project Structure ✅
**Completed:**
- [x] Created `Cargo.toml` with dual-mode support (standalone + cloudflare features)
- [x] Created `src/lib.rs` - Workers entry point
- [x] Created `wrangler.toml` - Deployment configuration
- [x] Set up D1, KV, R2, and Analytics Engine bindings

### 2.2 HTTP Honeypot Endpoints ✅
**Implemented:**
- [x] `/wp-admin` - Fake WordPress login
- [x] `/wp-login.php` - WordPress login handler (POST)
- [x] `/admin` - Generic admin panel
- [x] `/phpmyadmin` - phpMyAdmin login
- [x] `/api/v1/users` - Fake REST API
- [x] `/config.json` - Honeytoken (alerts when accessed)
- [x] `/*path` - Catch-all (logs everything to storage)

**Features:**
- Credential extraction from POST data
- GeoIP via Cloudflare headers (CF-IPCountry, CF-IPLatitude, CF-IPLongitude)
- Real client IP detection (CF-Connecting-IP, X-Forwarded-For)
- Event storage to D1 (or NullStorage fallback)
- Real-time WebSocket events

### 2.3 Dashboard & API ✅
**Endpoints:**
- [x] `/dashboard` - Static HTML dashboard
- [x] `/events` - WebSocket for real-time events
- [x] `/api/recent` - Recent events (JSON)
- [x] `/api/stats` - Statistics (JSON)

### 2.4 Durable Objects ✅
**Implemented:**
- [x] `EventCoordinator` DO for WebSocket coordination
- [x] Broadcast capability for real-time events
- [x] WebSocket connection management

### 2.5 Next Steps 📋
- [ ] Implement D1Storage adapter
- [ ] Add cron trigger handlers for aggregation
- [ ] Create deployment documentation
- [ ] Add alerting/webhook notifications

### Deployment Instructions

**Development (free - no D1 required):**
```bash
# Uses NullStorage - events logged but not persisted
wrangler dev
```

**With D1 (production):**
```bash
# Create D1 database
wrangler d1 create honeypot-events

# Update wrangler.toml with database_id

# Deploy
wrangler deploy
```

**Environment Variables:**
```bash
# Set secrets
wrangler secret put WEBHOOK_URL
wrangler secret put ALERT_API_KEY
```

---

## Deployment Modes & Feature Matrix

### Option 1: Workers-Only (HTTP Honeypot)
**Best for:** Zero-cost operation, edge deployment, web application attacks

**Available:**
- ✅ HTTP/HTTPS honeypot endpoints (`/wp-admin`, `/admin`, `/phpmyadmin`)
- ✅ Fake API endpoints (`/api/v1/users`)
- ✅ Honeytokens (`/config.json`)
- ✅ Real-time dashboard via WebSocket
- ✅ D1 database storage
- ✅ GeoIP via Cloudflare headers

**NOT Available:**
- ❌ FTP (port 21) - Workers cannot bind to TCP ports
- ❌ SSH (port 22) - Workers cannot bind to TCP ports  
- ❌ Telnet (port 23) - Workers cannot bind to TCP ports
- ❌ Raw TCP protocols - Workers are HTTP-only

**Cost:** FREE (within Workers free tier limits)

---

### Option 2: Standalone (Full Protocol Support)
**Best for:** Complete honeypot coverage, research, high-interaction

**Available:**
- ✅ FTP (port 21) - Full FTP protocol with fake filesystem
- ✅ SSH (port 22) - Full SSH server with fake shell
- ✅ Telnet (port 23) - Full Telnet protocol
- ✅ 1000+ TCP ports - Generic banner responses
- ✅ ICMP ping capture
- ✅ HTTP dashboard (same as Workers)
- ✅ SQLite database (local file)

**NOT Available:**
- ❌ Cloudflare edge distribution
- ❌ Automatic DDoS protection
- ❌ Requires server/VPS to run

**Cost:** VPS ~$5-20/month

**Deploy:**
```bash
# Local development
cargo run --features standalone

# Production (Docker)
docker-compose up -d
```

---

### Option 3: Spectrum + Workers (Recommended for Production)
**Best for:** Maximum coverage with edge benefits, no VPS needed

**Architecture:**
```
┌───────────────────────────────────────────────────────────────┐
│                    Cloudflare Edge                            │
│  ┌─────────────────────┐  ┌──────────────────────────────┐   │
│  │  Spectrum (TCP)     │  │      Workers (HTTP)          │   │
│  │  - FTP:21           │  │  - /wp-admin                 │   │
│  │  - SSH:22           │  │  - /admin                    │   │
│  │  - Telnet:23        │  │  - Dashboard                 │   │
│  │  - MySQL:3306       │  │  - API                       │   │
│  │  - 1000+ ports      │  │  - Real-time events          │   │
│  └──────────┬──────────┘  └──────────────┬───────────────┘   │
│             │                            │                    │
│             └────────────┬───────────────┘                    │
│                          │                                     │
│               ┌──────────▼──────────┐                         │
│               │  D1 Database        │                         │
│               │  (Event storage)    │                         │
│               └─────────────────────┘                         │
└───────────────────────────────────────────────────────────────┘
                              │
                    ┌─────────▼──────────┐
                    │  Origin Server     │
                    │  (handles actual   │
                    │   TCP protocols)   │
                    └────────────────────┘
```

**How it works:**
1. **Spectrum** proxies TCP traffic (FTP, SSH, Telnet) through Cloudflare edge
2. **Workers** handles HTTP attacks and dashboard
3. Both log events to **D1** database
4. Single dashboard shows ALL attacks (HTTP + TCP)

**Cost:**
- Workers: FREE (100k requests/day)
- Spectrum: Pro plan required ($20/month) + usage
- D1: FREE (5M reads/day, 100K writes/day)

**Setup:**
```bash
# 1. Deploy Workers (HTTP honeypot)
wrangler deploy

# 2. Configure Spectrum (via Cloudflare Dashboard or API)
# - Add FTP (21), SSH (22), Telnet (23) applications
# - Point to origin server that handles TCP protocols

# 3. Origin server runs TCP protocol handlers
#    (Can be the standalone binary in TCP-only mode)
```

**Origin Options:**
- **A. Cloudflare Containers** - Run TCP handlers in containers (no VPS needed)
- **B. VPS/Server** - Traditional origin server ($5-20/month)

---

#### Option 3A: Spectrum + Cloudflare Containers (Fully Cloudflare-Native)
**Best for:** No server management, everything on Cloudflare platform

**How it works:**
1. **Spectrum** proxies TCP to **Cloudflare Containers**
2. **Containers** run TCP handlers (FTP, SSH, Telnet)
3. **Workers** handles HTTP and dashboard
4. Both use **D1** for events

**Benefits:**
- ✅ No VPS management (serverless containers)
- ✅ Auto-scaling
- ✅ Same network as Workers (low latency)
- ✅ Pay-per-use (not fixed monthly cost)

**Cost:**
- Spectrum: $20/month (Pro plan)
- Containers: ~$0.0001/vCPU-second
- Workers + D1: FREE

**Setup:**
```bash
# Build and deploy container
docker build -t honeypot-tcp -f Dockerfile.tcp .
wrangler containers deploy honeypot-tcp

# Configure Spectrum to point to container
```

---

#### Option 3B: Spectrum + VPS (Traditional)
**Best for:** Full control, existing infrastructure

**Benefits:**
- ✅ Full control over server
- ✅ Widely available (no beta/early access)
- ✅ Predictable fixed cost

**Cost:**
- Spectrum: $20/month
- VPS: $5-20/month

---

### Containers vs VPS Comparison

| Feature | Cloudflare Containers | VPS |
|---------|----------------------|-----|
| **Management** | None (serverless) | Full server management |
| **Scaling** | Automatic | Manual |
| **Cost** | Per-use (~$0.0001/vCPU-sec) | Fixed monthly |
| **Availability** | Beta/Early Access | Widely available |
| **TCP Support** | ✅ Yes | ✅ Yes |

---

**Benefits over VPS Bridge:**
- ✅ DDoS protection for TCP protocols
- ✅ No exposed server IP (hidden behind Spectrum)
- ✅ Geo-distributed edge (faster connections)
- ✅ Unified dashboard (HTTP + TCP events)
- ✅ Anycast network (better performance)

**Note:** Spectrum requires Cloudflare Pro plan or higher ($20/month minimum)

---

## Protocol Coverage Matrix

| Protocol | Port | Workers | Standalone | Spectrum + Workers |
|----------|------|---------|------------|-------------------|
| HTTP/HTTPS | 80/443 | ✅ | ✅ | ✅ (Workers) |
| WordPress Admin | 80/443 | ✅ | ✅ | ✅ (Workers) |
| phpMyAdmin | 80/443 | ✅ | ✅ | ✅ (Workers) |
| REST API | 80/443 | ✅ | ✅ | ✅ (Workers) |
| FTP | 21 | ❌ | ✅ | ✅ (Spectrum) |
| SSH | 22 | ❌ | ✅ | ✅ (Spectrum) |
| Telnet | 23 | ❌ | ✅ | ✅ (Spectrum) |
| SMTP | 25 | ❌ | ✅ | ✅ (Spectrum) |
| MySQL | 3306 | ❌ | ✅ | ✅ (Spectrum) |
| Redis | 6379 | ❌ | ✅ | ✅ (Spectrum) |
| Minecraft | 25565 | ❌ | ✅ | ✅ (Spectrum) |
| Generic TCP | 1000+ | ❌ | ✅ | ✅ (Spectrum) |
| ICMP/Ping | N/A | ❌ | ✅ | ❌ (not supported) |

**Key Insight:** 
- Workers-only covers ~60% of common attack vectors (HTTP-based)
- Standalone covers 100% (requires VPS/server)
- **Spectrum + Workers covers 95%** with edge benefits (requires Pro plan)

### Spectrum Requirements

To use Spectrum for TCP protocols:
1. **Cloudflare Pro Plan** ($20/month) or higher
2. **Origin server** running TCP protocol handlers
3. **Spectrum applications** configured for each port

**Example Spectrum Configuration:**
```bash
# Via Cloudflare API
curl -X POST "https://api.cloudflare.com/client/v4/zones/{zone_id}/spectrum/apps" \
  -H "Authorization: Bearer $CF_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{
    "protocol": "tcp/22",
    "dns": {"type": "CNAME", "name": "ssh.example.com"},
    "origin_direct": ["tcp://origin-server.example.com:22"],
    "ip_firewall": true,
    "proxy_protocol": false
  }'
```

---

## Recommendation by Use Case

| Use Case | Recommended Mode | Why |
|----------|------------------|-----|
| Learning/Testing | Workers | Free, easy to deploy |
| Web App Research | Workers | Focus on HTTP attacks |
| Production Security | **Spectrum + Workers** | Maximum coverage with edge protection |
| Enterprise/High-Security | **Spectrum + Workers** | DDoS protection, hidden origin IP |
| Threat Intelligence | Standalone | Full protocol analysis, custom sensors |
| Cost-Conscious | Workers | Completely free (HTTP only) |
| High-Volume HTTP | Workers | 100k free requests/day |
| High-Volume TCP | **Spectrum** | Unlimited TCP connections |

### Decision Tree

```
Do you need TCP protocols (FTP/SSH/Telnet)?
├── NO → Use Workers (FREE)
│
└── YES → Do you have Cloudflare Pro plan ($20/month)?
    ├── YES → Use Spectrum + Workers (edge protection, DDoS mitigation)
    │
    └── NO → Use Standalone on VPS ($5-20/month)
        └── Upgrade to Spectrum later if needed!
```


### 2.1 Migrate Web Layer to Workers
**Goal:** Get the dashboard and API running on Workers.

**Tasks:**
- [ ] Create `workers-rs` project structure
- [ ] Migrate routes to `worker::Router`:
  ```rust
  #[event(fetch)]
  pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
      let storage = D1Storage::new(env.d1("DB")?);
      let config = KVConfig::new(env.kv("CONFIG")?);
      
      Router::new()
          .get("/", index_handler)
          .get("/api/recent", recent_handler)
          .get("/api/stats", stats_handler)
          .get("/api/events", events_sse_handler)
          .post("/api/ingest", ingest_handler)  // For external honeypots
          .with_data(AppState { storage, config })
          .run(req, env)
          .await
  }
  ```
- [ ] Migrate static files to Workers Assets or R2
- [ ] Update frontend JS for Workers environment

### 2.2 SSE Implementation for Workers
**Goal:** Real-time event streaming without long-running connections.

**Challenge:** Workers have 50ms-30s CPU time limits per request.

**Solution:** Use Durable Objects for SSE coordination:
- [ ] Create `EventStreamCoordinator` Durable Object
- [ ] Store recent events in DO memory (circular buffer, last 100)
- [ ] Clients connect via SSE, DO pushes updates
- [ ] Fallback: Client-side polling for Workers free tier

**Implementation:**
```rust
#[durable_object]
pub struct EventStream {
    state: State,
    clients: Vec<WebSocket>, // Or SSE streams
    recent_events: VecDeque<AttackEvent>,
}

impl DurableObject for EventStream {
    async fn fetch(&mut self, req: Request) -> Result<Response> {
        match req.path().as_deref() {
            "/connect" => self.handle_sse(req).await,
            "/broadcast" => self.handle_broadcast(req).await,
            _ => Response::error("Not found", 404),
        }
    }
}
```

### 2.3 HTTP Honeypot Endpoints
**Goal:** Emulate vulnerable web applications.

**Tasks:**
- [ ] Create `src/honeypot/http/` module
- [ ] Implement fake admin panels:
  - `/wp-admin` (WordPress login)
  - `/admin` (Generic admin)
  - `/phpmyadmin` (Database admin)
  - `/api/v1/users` (REST API with fake data)
- [ ] Add credential capture for POST requests
- [ ] Implement deceptive responses (fake 500 errors, debug info)
- [ ] Add "honeytoken" API keys that trigger alerts when used

### 2.4 GeoIP on Workers
**Goal:** Country detection without MaxMind database.

**Solution:** Use Cloudflare's built-in headers:
```rust
fn get_geoip(req: &Request) -> Option<GeoLocation> {
    let country = req.headers().get("CF-IPCountry").ok()??;
    // Use Cloudflare's lat/long headers if available
    // Or map country code to approximate coordinates
    Some(GeoLocation {
        country_code: country,
        latitude: country_to_lat(&country)?,
        longitude: country_to_lon(&country)?,
    })
}
```

**Note:** Less precise than MaxMind but free and zero overhead.

---

## Phase 3: Background Tasks & Data Management (Weeks 5-6)

### 3.1 Cron Triggers for Aggregation
**Goal:** Daily rollup stats without background processes.

**Implementation:**
```rust
#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let storage = D1Storage::new(env.d1("DB")?);
    
    match event.cron() {
        // Every hour: rollup previous hour
        "0 * * * *" => {
            let hour_bucket = get_previous_hour();
            storage.aggregate_hour(hour_bucket).await?;
        }
        // Daily at midnight: rollup previous day
        "0 0 * * *" => {
            let day_bucket = get_previous_day();
            storage.aggregate_day(day_bucket).await?;
        }
        // Weekly: prune old data
        "0 0 * * 0" => {
            storage.prune_old_data(RETENTION_DAYS).await?;
        }
        _ => {}
    }
}
```

**wrangler.toml:**
```toml
[triggers]
crons = ["0 * * * *", "0 0 * * *", "0 0 * * 0"]
```

### 3.2 Data Retention Policy
**Goal:** Automatic pruning to stay within D1 limits and control costs.

**Tasks:**
- [ ] Implement retention configuration (default: 30 days)
- [ ] Create pruning logic:
  ```rust
  async fn prune_old_data(&self, days: i64) -> Result<()> {
      let cutoff = now() - (days * 86400 * 1000);
      
      // Delete old events
      sqlx::query("DELETE FROM events WHERE timestamp < ?")
          .bind(cutoff)
          .execute(&self.pool)
          .await?;
      
      // Delete associated R2 payloads
      let old_keys = self.list_payload_keys_before(cutoff).await?;
      for key in old_keys.chunks(1000) {
          self.r2.delete_multiple(key).await?;
      }
      
      Ok(())
  }
  ```
- [ ] Add pruning metrics to dashboard

### 3.3 Write Buffer Pattern for D1
**Goal:** Batch writes to reduce D1 write costs.

**Challenge:** Workers are request-scoped, can't have background tasks.

**Solution:** 
- [ ] Use Durable Objects for buffering:
  ```rust
  #[durable_object]
  pub struct WriteBuffer {
      buffer: Vec<AttackEvent>,
      last_flush: Instant,
  }
  
  impl WriteBuffer {
      async fn add(&mut self, event: AttackEvent) {
          self.buffer.push(event);
          if self.buffer.len() >= 50 || self.last_flush.elapsed() > Duration::from_secs(5) {
              self.flush().await;
          }
      }
      
      async fn flush(&mut self) {
          if self.buffer.is_empty() { return; }
          
          // Batch insert to D1
          let stmt = self.build_batch_insert(&self.buffer);
          self.env.d1("DB").exec(&stmt).await?;
          
          self.buffer.clear();
          self.last_flush = Instant::now();
      }
  }
  ```
- [ ] Alarm-based flushing (5-second intervals)

### 3.4 Analytics Engine Integration
**Goal:** Cost-effective metrics aggregation.

**Tasks:**
- [ ] Send attack events to Analytics Engine:
  ```rust
  let analytics = env.analytics_engine("ATTACKS")?;
  analytics.write_data_point(&DataPoint {
      blobs: vec![event.ip, event.service, event.country_code],
      doubles: vec![event.latitude, event.longitude],
      indexes: vec![event.timestamp.to_string()],
  })?;
  ```
- [ ] Use Analytics Engine for:
  - Real-time attack rates
  - Geographic distribution
  - Top attacker IPs (with sampling for high volume)
- [ ] Keep detailed events in D1 for investigation

**Cost:** Analytics Engine has generous free tier, good for high-volume metrics.

---

## Phase 4: Alerting, Testing & API (Weeks 7-8)

### 4.1 Webhook & Alerting System
**Goal:** Real-time notifications for security events.

**Tasks:**
- [ ] Create `src/alerts/mod.rs`:
  ```rust
  pub struct AlertManager {
      webhook_url: Option<String>,
      threshold: u32,
      cooldown: Duration,
  }
  
  impl AlertManager {
      pub async fn check_and_alert(&self, event: &AttackEvent) {
          // Check conditions
          if self.is_credential_capture(event) {
              self.send_alert(Alert::CredentialCaptured(event)).await;
          }
          if self.is_high_volume_attack(event.ip).await {
              self.send_alert(Alert::HighVolumeAttack(event.ip)).await;
          }
      }
      
      async fn send_alert(&self, alert: Alert) {
          if let Some(url) = &self.webhook_url {
              reqwest::post(url)
                  .json(&alert.to_slack())
                  .send()
                  .await?;
          }
      }
  }
  ```
- [ ] Support webhook formats:
  - Slack
  - Discord
  - Microsoft Teams
  - Generic JSON webhook
- [ ] Add honeytoken alerting (API key usage)
- [ ] Implement alert throttling/cooldown

### 4.2 Testing Framework
**Goal:** Comprehensive test coverage.

**Tasks:**
- [ ] Unit tests for storage adapters (mock D1/KV)
- [ ] Integration tests using `worker::Instance`:
  ```rust
  #[tokio::test]
  async fn test_event_ingestion() {
      let instance = Instance::new("./dist").await?;
      let resp = instance.fetch(Request::new(
          "http://localhost/api/ingest",
          Method::Post,
          Some(r#"{"ip": "1.2.3.4", "service": "http"}"#.into()),
      )).await?;
      assert_eq!(resp.status_code(), 200);
  }
  ```
- [ ] Add GitHub Actions CI/CD:
  - Run tests on PR
  - Deploy to Cloudflare on merge
  - Integration tests against live Workers
- [ ] Load testing with `wrk` or `k6`

### 4.3 OpenAPI Documentation
**Goal:** Documented API for integration.

**Tasks:**
- [ ] Create `openapi.yaml`:
  ```yaml
  openapi: 3.0.0
  info:
    title: Honeypot API
    version: 1.0.0
  paths:
    /api/events:
      get:
        summary: Get recent attack events
        parameters:
          - name: limit
            in: query
            schema:
              type: integer
              default: 25
        responses:
          200:
            description: List of events
            content:
              application/json:
                schema:
                  $ref: '#/components/schemas/EventList'
  ```
- [ ] Auto-generate docs with `redoc` or `swagger-ui`
- [ ] Add API authentication (API keys)

### 4.4 Authentication & Authorization
**Goal:** Secure the dashboard and API.

**Implementation Options:**

**Option A: Cloudflare Access (Easiest)**
- Use Cloudflare Zero Trust Access policies
- No code changes required
- SSO integration

**Option B: API Key Auth**
```rust
async fn auth_middleware(req: Request, ctx: RouteContext<AppState>) -> Result<Response> {
    let api_key = req.headers().get("X-API-Key")?;
    let valid_key = ctx.kv("API_KEYS")?.get(api_key).await?;
    
    if valid_key.is_none() {
        return Response::error("Unauthorized", 401);
    }
    
    ctx.next().await
}
```

**Option C: JWT with Cloudflare
- Use Cloudflare's JWT validation
- Support for custom claims

---

## Phase 5: Advanced Features & Federation (Weeks 9-10)

### 5.1 TCP Bridge (Optional VPS Component)
**Goal:** Full honeypot parity with TCP protocols.

**Architecture:**
```
┌─────────────────┐      ┌──────────────────┐
│  TCP Bridge VPS │──────▶│  Workers API     │
│  - SSH (22)     │  HTTPS│  /api/ingest     │
│  - FTP (21)     │      │                  │
│  - Telnet (23)  │      │  (D1 storage)    │
│  - Custom ports │      │                  │
└─────────────────┘      └──────────────────┘
```

**Implementation:**
- [ ] Create separate `tcp-bridge` crate
- [ ] Minimal Rust binary that listens on TCP ports
- [ ] Forwards events to Workers via HTTP API
- [ ] Uses mTLS or API key for authentication
- [ ] Can run on cheapest VPS (~$5/month)

**Benefits:**
- Keeps expensive TCP handling off Workers
- Centralized storage in D1
- Can deploy multiple bridges globally

### 5.2 Federation Support
**Goal:** Multiple honeypot nodes, one dashboard.

**Tasks:**
- [ ] Add `node_id` to events
- [ ] Create node registration API
- [ ] Per-node filtering in dashboard
- [ ] Cross-node correlation

### 5.3 Machine Learning Integration
**Goal:** Anomaly detection and attack classification.

**Approach:**
- [ ] Use Cloudflare Workers AI (if available) or external API
- [ ] Pattern detection:
  - Credential stuffing detection
  - Bot vs human differentiation
  - Attack campaign correlation
- [ ] Store classifications in D1

### 5.4 Cost Optimization
**Goal:** Monitor and optimize Cloudflare costs.

**Tasks:**
- [ ] Add cost tracking dashboard:
  - D1 reads/writes per day
  - R2 storage growth
  - Workers requests
  - Analytics Engine usage
- [ ] Implement sampling for high-volume events:
  ```rust
  if high_volume_ip && random() > 0.1 {
      // Sample 10% of events from heavy attackers
      return Ok(());
  }
  ```
- [ ] Compression for R2 payloads
- [ ] Cache warming for common queries

---

## Deployment Configuration

### wrangler.toml Template
```toml
name = "honeypot"
main = "src/worker.rs"
compatibility_date = "2024-01-01"

[build]
command = "cargo install -q worker-build && worker-build --release"

[[d1_databases]]
binding = "DB"
database_name = "honeypot-events"
database_id = "your-db-id"

[[kv_namespaces]]
binding = "CONFIG"
id = "your-kv-id"

[[r2_buckets]]
binding = "PAYLOADS"
bucket_name = "honeypot-payloads"

[[analytics_engine_datasets]]
binding = "ANALYTICS"
dataset = "honeypot-metrics"

[triggers]
crons = ["0 * * * *", "0 0 * * *", "0 0 * * 0"]

[vars]
HONEYPOT_RETENTION_DAYS = "30"
HONEYPORT_ROLLUP_ENABLED = "true"
HONEYPOT_HTTP_ENABLED = "true"

# Secrets (set via wrangler secret put):
# - WEBHOOK_URL
# - ALERT_API_KEY
# - TCP_BRIDGE_TOKEN
```

### Environment Strategy

| Environment | Storage | Retention | Features |
|-------------|---------|-----------|----------|
| Dev | SQLite (local) | 7 days | HTTP only |
| Staging | D1 (test DB) | 14 days | HTTP + test bridge |
| Prod | D1 + R2 | 90 days | All features |

---

## Success Metrics

**Technical:**
- [ ] Zero data loss during migration
- [ ] <100ms p99 API response time
- [ ] 99.9% uptime (Cloudflare SLA)
- [ ] <$50/month cost for 1M events/day

**Functional:**
- [ ] Feature parity with original (HTTP components)
- [ ] Real-time dashboard functional
- [ ] Alerting working for all event types
- [ ] API documentation complete

**Adoption:**
- [ ] Easy deployment (one-click deploy button)
- [ ] Clear migration guide
- [ ] Community contributions welcome

---

## Risk Mitigation

| Risk | Mitigation |
|------|------------|
| D1 limits exceeded | Implement sampling, archiving to R2 |
| Workers CPU time exceeded | Use Durable Objects for heavy ops, optimize queries |
| Data loss during migration | Parallel run, validation scripts, rollback plan |
| Cost overruns | Monitoring, alerts, automatic sampling |
| TCP features not available | Document workaround, provide bridge solution |

---

## Timeline Summary

| Phase | Duration | Key Deliverables |
|-------|----------|------------------|
| Phase 1 | Weeks 1-2 | Storage adapter, D1 schema, config system |
| Phase 2 | Weeks 3-4 | Workers web layer, SSE, HTTP honeypot |
| Phase 3 | Weeks 5-6 | Cron jobs, retention, analytics engine |
| Phase 4 | Weeks 7-8 | Alerting, tests, API docs, auth |
| Phase 5 | Weeks 9-10 | TCP bridge, federation, ML, optimization |

**Total: 10 weeks for full migration**

**MVP (Phases 1-2 only): 4 weeks** - HTTP honeypot with dashboard

---

## Next Steps

1. **Start with Phase 1.1** - Create storage abstraction
2. **Set up Cloudflare account** and provision D1, KV, R2
3. **Create feature branch** for Workers migration
4. **Set up CI/CD** early (GitHub Actions + Wrangler)
5. **Document as you go** - API docs, deployment guide

**Immediate Action Items:**
- [ ] Review this roadmap with team
- [ ] Set up Cloudflare resources
- [ ] Create GitHub issues for each Phase 1 task
- [ ] Begin storage adapter implementation
