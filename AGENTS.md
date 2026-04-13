# AGENTS.md - Honeypot Project Guidelines

**Purpose:** This file contains instructions and guidelines for AI agents working on the Honeypot codebase.

**Last Updated:** 2025-04-13

---

## Core Principles

### 1. Test-Driven Development (TDD) is Mandatory

**Rule:** All new features and refactors MUST follow TDD.

**The TDD Cycle:**
```
1. RED    → Write a failing test
2. GREEN  → Write minimal code to make it pass
3. REFACTOR → Clean up while keeping tests green
```

**Requirements:**
- [ ] **Before writing implementation code**, create a test that defines the expected behavior
- [ ] Tests must fail initially (verify the test is actually testing something)
- [ ] Write minimal code to make the test pass
- [ ] Refactor with confidence (tests ensure no regression)
- [ ] No code is "done" until tests are passing and code is committed

**Test Coverage Expectations:**
| Component | Minimum Coverage | Notes |
|-----------|------------------|-------|
| Storage adapters | 90% | All CRUD operations, edge cases |
| API handlers | 85% | Happy path + error cases |
| Webhook/alerting | 80% | Mock external services |
| Background tasks | 75% | Cron job logic, aggregation |
| Configuration | 80% | All config providers |

**Testing Tools:**
- **Unit tests:** `cargo test` with standard Rust testing
- **Integration tests:** Use `worker::Instance` for Workers tests
- **Mocking:** Use `mockall` for trait mocking, `wiremock` for HTTP
- **Fixtures:** Create test fixtures in `tests/fixtures/`

**Example TDD Workflow:**
```rust
// 1. Write test first (RED)
#[tokio::test]
async fn test_d1_storage_insert_event() {
    let mock_db = create_mock_d1();
    let storage = D1Storage::new(mock_db);
    
    let event = create_test_event();
    let id = storage.insert_event(&event).await.unwrap();
    
    assert!(id > 0);
    assert_eq!(mock_db.get_inserted_events().len(), 1);
}

// 2. Implement (GREEN)
impl D1Storage {
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64> {
        // Minimal implementation
        self.db.exec("INSERT INTO events ...").await?;
        Ok(self.db.last_insert_id())
    }
}

// 3. Refactor if needed (keep tests green)
```

**No-Go:**
- ❌ Writing implementation before tests
- ❌ Skipping tests because "it's simple"
- ❌ Committing code with failing tests
- ❌ Removing tests to make code "pass"

---

### 2. Roadmap-Driven Development

**Rule:** All work must align with the current roadmap phase.

**Current Phase:** See `ROADMAP.md` for active phase

**Workflow:**
1. **Before starting work:**
   - [ ] Check `ROADMAP.md` for current phase
   - [ ] Identify the specific task/feature from the roadmap
   - [ ] Create a GitHub issue referencing the roadmap item

2. **During development:**
   - [ ] Update roadmap status (mark items as "In Progress")
   - [ ] Add notes for any discovered blockers or changes

3. **After completion:**
   - [ ] Mark roadmap item as "Complete"
   - [ ] Update "Actual vs Expected" notes
   - [ ] Document any scope changes or learnings

**Roadmap Status Format:**
```markdown
- [x] Task description (COMPLETED - 2025-04-15)
  - Notes: Implemented with minor change to schema (added index)
- [~] Task description (IN PROGRESS)
- [ ] Task description (PENDING)
```

---

### 3. Modular Architecture Enforcement

**Rule:** Code must be modular and storage-agnostic.

**Storage Adapter Pattern:**
All storage implementations must follow the trait defined in `src/storage/mod.rs`:

```rust
#[async_trait]
pub trait Storage: Send + Sync {
    async fn insert_event(&self, event: &AttackEvent) -> Result<i64>;
    async fn get_recent_events(&self, limit: i32) -> Result<Vec<AttackEvent>>;
    async fn get_stats(&self, hours: i64) -> Result<StatsResponse>;
    // ... etc
}
```

**Requirements:**
- [ ] Business logic must NOT depend on specific storage (SQLite, D1, etc.)
- [ ] Use trait objects or generics for storage injection
- [ ] Each storage implementation must have comprehensive tests
- [ ] Configuration determines which storage is used at runtime

**Adding New Storage:**
1. Create new file in `src/storage/{name}.rs`
2. Implement `Storage` trait
3. Add tests in `tests/storage/{name}_test.rs`
4. Update configuration to support new storage type
5. Document in `ROADMAP.md` if part of current phase

---

### 4. Configuration-Driven Behavior

**Rule:** All features must be configurable without code changes.

**Configuration Priority (highest to lowest):**
1. Environment variables (for secrets)
2. KV store (for runtime config changes)
3. Config files (for defaults)
4. Hardcoded defaults (last resort)

**Feature Flags:**
All major features must have enable/disable toggles:
- `honeypot_http_enabled` - HTTP honeypot endpoints
- `honeypot_rollups_enabled` - Daily aggregation
- `honeypot_webhooks_enabled` - Alert webhooks
- `honeypot_retention_days` - Data retention period

**Testing Config:**
- Tests should verify behavior with feature enabled AND disabled
- Mock config provider for testing different configurations

---

### 5. Cost-Conscious Design

**Rule:** Every feature must consider Cloudflare pricing.

**Current Pricing Context (D1):**
- Reads: First 5M/day free, then $1 per 25M
- Writes: First 100K/day free, then $1 per 500K
- Storage: 5GB free, then $0.25/month per additional GB

**Design Principles:**
- [ ] Batch writes when possible (reduces write operations)
- [ ] Use rollups for historical queries (reduces reads)
- [ ] Cache aggressively (reduce repeated reads)
- [ ] Compress large payloads before storage (reduce storage cost)
- [ ] Sample high-volume data when appropriate

**Cost Monitoring:**
- Add metrics for: reads, writes, storage size
- Alert when approaching free tier limits
- Document cost implications in PR descriptions

---

### 6. Documentation Requirements

**Rule:** Code is not complete without documentation.

**Required Documentation:**
- [ ] **Rust doc comments** for all public functions (`///`)
- [ ] **Module-level docs** explaining purpose and usage
- [ ] **README updates** for new features
- [ ] **API docs** (OpenAPI spec) for new endpoints
- [ ] **Configuration docs** for new settings

**Doc Comment Template:**
```rust
/// Brief description of function
///
/// # Arguments
/// * `param` - Description of parameter
///
/// # Returns
/// Description of return value
///
/// # Errors
/// Conditions under which errors occur
///
/// # Example
/// ```
/// let result = my_function(arg).await?;
/// ```
```

---

### 7. Error Handling Standards

**Rule:** All errors must be handled explicitly and informatively.

**Requirements:**
- [ ] Use `Result<T, E>` for all fallible operations
- [ ] Create custom error types for domain errors
- [ ] Never use `unwrap()` or `expect()` in production code
- [ ] Log errors with context using `tracing`
- [ ] Return appropriate HTTP status codes in API

**Error Type Pattern:**
```rust
#[derive(thiserror::Error, Debug)]
pub enum StorageError {
    #[error("Database error: {0}")]
    Database(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
}
```

---

## Development Workflow

### Starting a New Task

1. **Check Roadmap**
   ```bash
   cat ROADMAP.md | grep -A 5 "Current Phase"
   ```

2. **Create Feature Branch**
   ```bash
   git checkout -b feature/phase-1-storage-adapter
   ```

3. **Write Tests First**
   - Create test file
   - Write failing tests
   - Run `cargo test` to verify they fail

4. **Implement Feature**
   - Write minimal code to pass tests
   - Refactor while keeping tests green

5. **Update Roadmap**
   - Mark item as completed
   - Add any notes or deviations

6. **Commit**
   ```bash
   git add .
   git commit -m "feat(phase-1): add D1 storage adapter
   
   - Implements Storage trait for Cloudflare D1
   - Includes batch insert for write efficiency
   - Tests: 95% coverage
   
   Closes #42"
   ```

### Code Review Checklist

Before marking any work complete, verify:

- [ ] Tests written and passing (`cargo test`)
- [ ] No `unwrap()` or `expect()` in new code
- [ ] Documentation updated (doc comments, README if needed)
- [ ] Roadmap updated with status
- [ ] Cost implications considered
- [ ] Configuration added if needed
- [ ] Error handling comprehensive
- [ ] Follows modular architecture

---

## Testing Guidelines

### Test Organization

```
tests/
├── unit/
│   ├── storage/
│   │   ├── sqlite_test.rs
│   │   ├── d1_test.rs
│   │   └── hybrid_test.rs
│   ├── handlers/
│   │   └── http_test.rs
│   └── config_test.rs
├── integration/
│   ├── api_test.rs
│   └── webhook_test.rs
├── fixtures/
│   ├── events.rs
│   └── mock_storage.rs
└── helpers/
    └── test_db.rs
```

### Mocking External Services

**D1 Mock:**
```rust
#[derive(Default)]
struct MockD1Database {
    events: Arc<Mutex<Vec<AttackEvent>>>,
}

impl MockD1Database {
    async fn exec(&self, query: &str) -> Result<D1Result> {
        // Record query, return mock data
    }
}
```

**HTTP Mock (for webhooks):**
```rust
use wiremock::{MockServer, Mock, ResponseTemplate};

async fn setup_webhook_mock() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}
```

### Running Tests

```bash
# All tests
cargo test

# Specific test
cargo test test_d1_storage_insert_event

# With output
cargo test -- --nocapture

# Coverage (requires cargo-tarpaulin)
cargo tarpaulin --out Html
```

---

## Cloudflare Workers Specific Guidelines

### Local Development

```bash
# Install dependencies
cargo install -q worker-build

# Build for Workers
worker-build --release

# Run locally
wrangler dev
```

### Testing Workers

```rust
#[tokio::test]
async fn test_worker_endpoint() {
    let worker = worker::Instance::new("./dist").await.unwrap();
    
    let req = Request::new(
        "http://localhost/api/events",
        Method::Get,
        None,
    );
    
    let resp = worker.fetch(req).await.unwrap();
    assert_eq!(resp.status_code(), 200);
}
```

### Environment Setup

Required secrets (set via `wrangler secret put`):
- `WEBHOOK_URL` - For Slack/Discord alerts
- `ALERT_API_KEY` - For API authentication
- `TCP_BRIDGE_TOKEN` - For VPS bridge authentication

---

## Common Patterns

### Adding a New Storage Implementation

1. Create `src/storage/{name}.rs`
2. Implement `Storage` trait
3. Add tests in `tests/unit/storage/{name}_test.rs`
4. Update `src/storage/mod.rs` exports
5. Add configuration option in `src/config.rs`
6. Document in README

### Adding a New API Endpoint

1. Add route in `src/web/routes.rs`
2. Write handler function with tests
3. Add to OpenAPI spec
4. Add authentication if needed
5. Update frontend to use endpoint
6. Add integration test

### Adding a New Protocol Handler

1. Create module in `src/handlers/{protocol}.rs`
2. Implement trait if applicable
3. Add tests (mock TCP stream)
4. Add to `src/handlers/mod.rs`
5. Update configuration
6. Document in deployment guide

---

## Anti-Patterns (Don't Do This)

### ❌ Testing Anti-Patterns
```rust
// BAD: Test with no assertions
#[test]
fn test_something() {
    let result = do_something();
    // No assertion!
}

// BAD: Test depends on external state
#[test]
async fn test_database() {
    let db = real_database_connection(); // Don't use real DB in unit tests
    // ...
}

// BAD: Ignoring errors
let _ = storage.insert_event(&event).await; // Always handle errors
```

### ❌ Code Anti-Patterns
```rust
// BAD: unwrap in production
let config = std::fs::read_to_string("config.toml").unwrap();

// BAD: Hardcoded values
if service == "http" { // Use constants or enums

// BAD: Blocking async runtime
let data = std::fs::read("file.txt")?; // Use tokio::fs instead
```

### ❌ Architecture Anti-Patterns
```rust
// BAD: Direct storage dependency in handler
async fn handler() {
    let db = D1Storage::new(...); // Don't create storage in handler
    // ...
}

// BAD: Business logic in storage layer
impl D1Storage {
    async fn insert_and_alert(&self, event: &Event) {
        // Alerting is business logic, not storage!
    }
}
```

---

## Resources

- [Rust Testing Best Practices](https://doc.rust-lang.org/book/ch11-00-testing.html)
- [Cloudflare Workers Documentation](https://developers.cloudflare.com/workers/)
- [D1 Documentation](https://developers.cloudflare.com/d1/)
- [Workers RS Crate](https://docs.rs/worker/latest/worker/)
- [ROADMAP.md](./ROADMAP.md) - Project roadmap
- [README.md](./README.md) - Project overview

---

## Questions?

If you encounter ambiguities:
1. Check this file first
2. Check ROADMAP.md for context
3. Default to: "Write tests first, ask questions later"
4. Document the decision in code comments

**Remember:** TDD + Modular Design + Documentation = Success
