//! Honeypot Cloudflare Workers Entry Point
//!
//! This module provides a Cloudflare Workers-native honeypot implementation.
//! It supports HTTP-based honeypot endpoints with:
//! - Fake admin panels (WordPress, phpMyAdmin, etc.)
//! - Real-time event streaming via Durable Objects
//! - D1 database for event storage
//! - KV for configuration
//!
//! # Deployment
//! ```bash
//! wrangler deploy
//! ```

#![cfg(feature = "cloudflare")]

use worker::*;
use serde_json::json;

mod storage;
mod config;
mod honeypot;

use storage::{AttackEvent, NullStorage};
use config::provider::KVConfig;
use honeypot::HoneypotRouter;

/// Main Worker entry point
#[event(fetch)]
pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    // Setup panic hook for better error messages
    console_error_panic_hook::set_once();

    // Route the request
    let router = Router::new();

    router
        // Health check
        .get("/", |_, _| Response::ok("🍯 Honeypot Worker Running"))

        // Honeypot endpoints
        .get_async("/wp-admin", |req, ctx| async move { handle_honeypot(req, ctx, "wordpress").await })
        .post_async("/wp-login.php", |req, ctx| async move { handle_honeypot(req, ctx, "wordpress").await })
        .get_async("/admin", |req, ctx| async move { handle_honeypot(req, ctx, "admin").await })
        .post_async("/admin", |req, ctx| async move { handle_honeypot(req, ctx, "admin").await })
        .get_async("/phpmyadmin", |req, ctx| async move { handle_honeypot(req, ctx, "phpmyadmin").await })
        .post_async("/phpmyadmin", |req, ctx| async move { handle_honeypot(req, ctx, "phpmyadmin").await })
        .get_async("/api/v1/users", |req, ctx| async move { handle_honeypot(req, ctx, "api").await })
        .get_async("/config.json", |req, ctx| async move { handle_honeypot(req, ctx, "honeytoken").await })

        // Real-time events endpoint (WebSocket/Durable Object)
        .get_async("/events", |req, ctx| async move { handle_events(req, ctx).await })

        // API endpoints
        .get_async("/api/recent", |req, ctx| async move { handle_api_recent(req, ctx).await })
        .get_async("/api/stats", |req, ctx| async move { handle_api_stats(req, ctx).await })
        .post_async("/api/ingest", |req, ctx| async move { handle_api_ingest(req, ctx).await })

        // Dashboard
        .get("/dashboard", |_, _| Response::ok(include_str!("../static/index.html")))

        // Catch all - log everything else
        .get_async("/*path", handle_catch_all)
        .post_async("/*path", handle_catch_all)
        .put_async("/*path", handle_catch_all)
        .delete_async("/*path", handle_catch_all)

        .run(req, env)
        .await
}

/// Handle honeypot endpoint requests
async fn handle_honeypot(mut req: Request, ctx: RouteContext<()>, endpoint: &str) -> Result<Response> {
    let ip = get_client_ip(&req);
    let method = req.method().to_string();
    let url = req.url()?;
    let path = url.path().to_string();

    // Read body if present
    let body = if method == "POST" || method == "PUT" {
        req.text().await.ok()
    } else {
        None
    };

    // Extract credentials from form data
    let credentials = body.as_ref().and_then(|b| {
        crate::honeypot::extract_credentials(b)
    });

    // Get GeoIP info from Cloudflare headers
    let country_code = req.headers().get("CF-IPCountry").ok().flatten();
    let latitude = req.headers().get("CF-IPLatitude").ok().flatten()
        .and_then(|s| s.parse().ok());
    let longitude = req.headers().get("CF-IPLongitude").ok().flatten()
        .and_then(|s| s.parse().ok());

    // Create event
    let mut event = AttackEvent::new(
        ip.clone(),
        endpoint.to_string(),
        443,
        format!("{} {}", method, path),
    );

    event = event.with_http_path(&path);

    if let Some((username, password)) = credentials {
        event = event.with_credentials(username, password);
    }

    if let Some(ref body_str) = body {
        event = event.with_payload(body_str.as_bytes().to_vec());
    }

    if let Some(cc) = country_code {
        event = event.with_geo(cc, latitude.unwrap_or(0.0), longitude.unwrap_or(0.0));
    }

    // Store event
    match get_storage(&ctx).await {
        Ok(storage) => {
            if let Err(e) = storage.insert_event(&event).await {
                console_log!("Failed to store event: {}", e);
            }
        }
        Err(e) => {
            console_log!("Failed to get storage: {}", e);
        }
    }

    // Return appropriate response based on endpoint
    let response_body = match endpoint {
        "wordpress" => wordpress_login_page(),
        "admin" => admin_login_page(),
        "phpmyadmin" => phpmyadmin_login_page(),
        "api" => r#"{"users":[{"id":1,"username":"admin"}]}"#,
        "honeytoken" => honeytoken_response(),
        _ => "404 Not Found",
    };

    let status = if endpoint == "honeytoken" { 200 } else { 401 };

    let mut resp = Response::ok(response_body)?;
    resp.headers_mut().set("Content-Type", "text/html")?;
    Ok(resp.with_status(status))
}

/// Handle catch-all requests (log everything)
async fn handle_catch_all(req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let ip = get_client_ip(&req);
    let method = req.method().to_string();
    let url = req.url()?;
    let path = url.path().to_string();

    // Get user agent
    let user_agent = req.headers().get("User-Agent").ok().flatten();

    // Create event
    let mut event = AttackEvent::new(
        ip.clone(),
        "http".to_string(),
        443,
        format!("{} {}\nUser-Agent: {:?}", method, path, user_agent),
    );

    event = event.with_http_path(&path);

    if let Some(ua) = user_agent {
        event = event.with_user_agent(ua);
    }

    // Get GeoIP info
    if let Some(cc) = req.headers().get("CF-IPCountry").ok().flatten() {
        event = event.with_geo(cc, 0.0, 0.0);
    }

    // Store event
    if let Ok(storage) = get_storage(&ctx).await {
        let _ = storage.insert_event(&event).await;
    }

    // Return 404 to appear as normal server
    let body = r##"<!DOCTYPE html>
<html>
<head><title>404 Not Found</title></head>
<body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
</body>
</html>"##;

    let mut resp = Response::ok(body)?;
    Ok(resp.with_status(404))
}

/// Handle real-time events via WebSocket
async fn handle_events(req: Request, _ctx: RouteContext<()>) -> Result<Response> {
    // Upgrade to WebSocket
    let pair = WebSocketPair::new()?;
    let client = pair.client;
    let mut server = pair.server;

    // Spawn a task to handle the WebSocket
    wasm_bindgen_futures::spawn_local(async move {
        // Send initial connection message
        let _ = server.send_with_str(
            &json!({
                "type": "connected",
                "message": "Event stream started"
            }).to_string()
        );

        // In a real implementation, this would connect to a Durable Object
        // for broadcasting events to all connected clients.
        // For now, we keep the connection open.
    });

                Response::from_websocket(client)
}

/// Handle API - recent events
async fn handle_api_recent(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    match get_storage(&ctx).await {
        Ok(storage) => {
            match storage.get_recent_events(25).await {
                Ok(events) => {
                    let json = json!({
                        "total": events.len(),
                        "events": events,
                    });
                    Response::from_json(&json)
                }
                Err(e) => Response::error(format!("Failed to get events: {}", e), 500),
            }
        }
        Err(e) => Response::error(format!("Storage error: {}", e), 500),
    }
}

/// Handle API - statistics
async fn handle_api_stats(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    match get_storage(&ctx).await {
        Ok(storage) => {
            match storage.get_stats(24).await {
                Ok(stats) => Response::from_json(&stats),
                Err(e) => Response::error(format!("Failed to get stats: {}", e), 500),
            }
        }
        Err(e) => Response::error(format!("Storage error: {}", e), 500),
    }
}

/// Handle API - ingest events from external honeypots (TCP bridge, etc.)
async fn handle_api_ingest(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
    // Verify API key if configured
    let api_key = ctx.var("HONEYPOT_API_KEY").ok()
        .map(|v| v.to_string());
    
    if let Some(expected_key) = api_key {
        let provided = req.headers()
            .get("Authorization")
            .ok()
            .flatten()
            .unwrap_or_default();
        let expected = format!("Bearer {}", expected_key);
        if provided != expected {
            return Response::error("Unauthorized", 401);
        }
    }

    // Parse the incoming event JSON
    let body = match req.text().await {
        Ok(body) => body,
        Err(e) => return Response::error(format!("Failed to read body: {}", e), 400),
    };

    // Try to parse as our AttackEvent
    let event: AttackEvent = match serde_json::from_str(&body) {
        Ok(event) => event,
        Err(e) => {
            // If it doesn't match our schema, create a generic event
            let ip = req.headers()
                .get("CF-Connecting-IP")
                .ok()
                .flatten()
                .unwrap_or_else(|| "unknown".to_string());
            
            let mut event = AttackEvent::new(
                ip,
                "external",
                0,
                format!("Ingested payload: {}", body),
            );
            event = event.with_payload(body.into_bytes());
            event
        }
    };

    // Store event
    match get_storage(&ctx).await {
        Ok(storage) => {
            if let Err(e) = storage.insert_event(&event).await {
                console_log!("Failed to store ingested event: {}", e);
                return Response::error(format!("Storage error: {}", e), 500);
            }
        }
        Err(e) => {
            console_log!("Failed to get storage: {}", e);
            return Response::error(format!("Storage error: {}", e), 500);
        }
    }

    Response::from_json(&json!({
        "success": true,
        "message": "Event ingested"
    }))
}

/// Get client IP from Cloudflare headers
fn get_client_ip(req: &Request) -> String {
    // Try CF-Connecting-IP first (most reliable)
    if let Ok(Some(ip)) = req.headers().get("CF-Connecting-IP") {
        return ip;
    }

    // Fallback to X-Forwarded-For
    if let Ok(Some(forwarded)) = req.headers().get("X-Forwarded-For") {
        if let Some(first) = forwarded.split(',').next() {
            return first.trim().to_string();
        }
    }

    // Final fallback
    "unknown".to_string()
}

/// Get storage backend based on configuration
async fn get_storage(_ctx: &RouteContext<()>) -> Result<Box<dyn crate::storage::Storage>> {
    // TODO: Implement D1 storage detection when using a newer worker crate
    // For now, always use NullStorage (events logged to console)
    console_log!("Using NullStorage - events will be logged but not persisted");
    Ok(Box::new(NullStorage::new()))
}

/// WordPress login page HTML
fn wordpress_login_page() -> &'static str {
    r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Log In ‹ WordPress</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f0f0f1; }
        #login { width: 320px; margin: 100px auto; padding: 26px 24px 46px; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,.13); }
        h1 { text-align: center; margin-bottom: 20px; }
        input { width: 100%; padding: 3px 10px; margin: 2px 6px 16px 0; font-size: 24px; border: 1px solid #8c8f94; }
        .button { background: #2271b1; color: #fff; border: none; padding: 10px; cursor: pointer; font-size: 16px; }
        .message { background: #fff; border-left: 4px solid #00a32a; padding: 12px; margin-bottom: 20px; }
        #nav { text-align: center; margin-top: 16px; }
    </style>
</head>
<body>
    <div id="login">
        <h1>WordPress</h1>
        <form name="loginform" method="post">
            <p>
                <label>Username or Email Address</label>
                <input type="text" name="log" class="input" size="20">
            </p>
            <p>
                <label>Password</label>
                <input type="password" name="pwd" class="input" size="20">
            </p>
            <p class="submit">
                <input type="submit" name="wp-submit" class="button" value="Log In">
            </p>
        </form>
        <div id="nav">
            <a href="#">Lost your password?</a>
        </div>
    </div>
</body>
</html>"##
}

/// Generic admin login page HTML
fn admin_login_page() -> &'static str {
    r##"<!DOCTYPE html>
<html>
<head>
    <title>Administrator Login</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f5f5f5; }
        .login-box { width: 300px; margin: 100px auto; padding: 30px; background: white; border-radius: 5px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h2 { text-align: center; color: #333; }
        input { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .error { color: #dc3545; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>Administrator Login</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Sign In</button>
        </form>
        <div class="error">Invalid credentials</div>
    </div>
</body>
</html>"##
}

/// phpMyAdmin login page HTML
fn phpmyadmin_login_page() -> &'static str {
    r##"<!DOCTYPE html>
<html>
<head>
    <title>phpMyAdmin</title>
    <style>
        body { font-family: sans-serif; background: #f5f5f5; margin: 0; }
        #page_content { margin: 0 auto; max-width: 400px; padding: 20px; }
        .loginform { background: white; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1 { color: #333; text-align: center; }
        input[type=text], input[type=password] { width: 100%; padding: 8px; margin: 8px 0; border: 1px solid #ccc; border-radius: 3px; box-sizing: border-box; }
        input[type=submit] { width: 100%; padding: 10px; background: #ddd; border: 1px solid #999; border-radius: 3px; cursor: pointer; }
        .error { color: red; margin-top: 10px; }
    </style>
</head>
<body>
    <div id="page_content">
        <div class="loginform">
            <h1>phpMyAdmin</h1>
            <form method="post">
                <input type="text" name="pma_username" placeholder="Username" required>
                <input type="password" name="pma_password" placeholder="Password" required>
                <input type="submit" value="Go">
            </form>
            <div class="error">Cannot log in to the MySQL server</div>
        </div>
    </div>
</body>
</html>"##
}

/// Honeytoken response (fake credentials)
fn honeytoken_response() -> &'static str {
    r#"{
    "database": {
        "host": "db.internal.example.com",
        "username": "HONEYTOKEN_USER_TRAP",
        "password": "THIS_IS_A_TRAP_DO_NOT_USE_12345"
    },
    "api_keys": {
        "stripe": "sk_live_HONEYTOKEN_1234567890_TRAP",
        "aws": "AKIAIOSFODNN7EXAMPLE_TRAP"
    }
}"#
}

#[durable_object]
pub struct EventCoordinator {
    state: State,
    clients: Vec<WebSocket>,
}

#[durable_object]
impl DurableObject for EventCoordinator {
    fn new(state: State, _env: Env) -> Self {
        Self {
            state,
            clients: Vec::new(),
        }
    }

    async fn fetch(&mut self, mut req: Request) -> Result<Response> {
        let url = req.url()?;
        match url.path() {
            "/ws" => {
                // Handle WebSocket upgrade
                let pair = WebSocketPair::new()?;
                let client = pair.client;
                let server = pair.server;

                self.clients.push(server);

    Response::from_websocket(client)
            }
            "/broadcast" => {
                // Broadcast message to all connected clients
                let body = req.text().await?;
                for client in &mut self.clients {
                    let _ = client.send_with_str(&body);
                }
                Response::ok("Broadcast sent")
            }
            _ => Response::error("Not found", 404),
        }
    }
}
