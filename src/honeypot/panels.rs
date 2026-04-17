//! Fake admin panel honeypot endpoints
//!
//! These endpoints emulate vulnerable web applications to capture:
//! - Login attempts with credentials
//! - Scanner fingerprints
//! - Exploit attempts

use crate::honeypot::{extract_credentials, log_attack, HoneypotEndpoint};
use crate::storage::Storage;
use anyhow::Result;
use std::sync::Arc;

/// WordPress admin panel honeypot
pub struct WordPressAdmin {
    failed_attempts: std::sync::atomic::AtomicU64,
}

impl WordPressAdmin {
    fn new() -> Self {
        Self {
            failed_attempts: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn login_page() -> &'static str {
        r#"<!DOCTYPE html>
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
        <h1><a href="https://wordpress.org/">WordPress</a></h1>
        <form name="loginform" method="post" action="/wp-login.php">
            <p>
                <label for="user_login">Username or Email Address</label>
                <input type="text" name="log" id="user_login" class="input" size="20">
            </p>
            <p>
                <label for="user_pass">Password</label>
                <input type="password" name="pwd" id="user_pass" class="input" size="20">
            </p>
            <p class="submit">
                <input type="submit" name="wp-submit" class="button" value="Log In">
            </p>
        </form>
        <p id="nav">
            <a href="/wp-login.php?action=lostpassword">Lost your password?</a>
        </p>
    </div>
</body>
</html>"#
    }

    fn error_page() -> &'static str {
        r#"<!DOCTYPE html>
<html>
<head><title>Log In ‹ WordPress</title></head>
<body>
    <div id="login">
        <div class="message error">Error: The password you entered is incorrect.</div>
        <form method="post">
            <p><input type="text" name="log" placeholder="Username"></p>
            <p><input type="password" name="pwd" placeholder="Password"></p>
            <p><input type="submit" value="Log In"></p>
        </form>
    </div>
</body>
</html>"#
    }
}

#[async_trait::async_trait]
impl HoneypotEndpoint for WordPressAdmin {
    fn path(&self) -> &'static str {
        "/wp-admin"
    }

    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)> {
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        // Extract credentials from POST body
        let credentials = body.and_then(extract_credentials);

        // Log the attempt
        let request = format!("POST /wp-login.php\nUser-Agent: {:?}", user_agent);
        log_attack(storage, ip, "wordpress", "/wp-admin", &request, credentials.clone()).await?;

        // Always return error (this is a honeypot!)
        // But increment counter to appear realistic
        if credentials.is_some() {
            self.failed_attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        Ok((Self::error_page().to_string(), 200))
    }
}

/// Generic admin panel honeypot
pub struct GenericAdmin;

impl GenericAdmin {
    fn login_page() -> &'static str {
        r#"<!DOCTYPE html>
<html>
<head>
    <title>Admin Login</title>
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
        <form method="POST" action="/admin/login">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Sign In</button>
        </form>
        <div id="error" class="error" style="display:none;">Invalid credentials</div>
    </div>
</body>
</html>"#
    }
}

#[async_trait::async_trait]
impl HoneypotEndpoint for GenericAdmin {
    fn path(&self) -> &'static str {
        "/admin"
    }

    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)> {
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        let credentials = body.and_then(extract_credentials);
        let request = format!("POST /admin\nUser-Agent: {:?}", user_agent);

        log_attack(storage, ip, "admin-panel", "/admin", &request, credentials).await?;

        Ok((Self::login_page().to_string(), 200))
    }
}

/// phpMyAdmin honeypot
pub struct PhpMyAdmin;

impl PhpMyAdmin {
    fn login_page() -> &'static str {
        r#"<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
    <meta charset="utf-8">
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
            <form method="post" action="index.php">
                <input type="hidden" name="server" value="1">
                <input type="text" name="pma_username" placeholder="Username" required>
                <input type="password" name="pma_password" placeholder="Password" required>
                <input type="submit" value="Go">
            </form>
            <div class="error" style="color: #d9534f; margin-top: 10px;">
                Cannot log in to the MySQL server
            </div>
        </div>
    </div>
</body>
</html>"#
    }
}

#[async_trait::async_trait]
impl HoneypotEndpoint for PhpMyAdmin {
    fn path(&self) -> &'static str {
        "/phpmyadmin"
    }

    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)> {
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        let credentials = body.and_then(extract_credentials);
        let request = format!("POST /phpmyadmin\nUser-Agent: {:?}", user_agent);

        log_attack(storage, ip, "phpmyadmin", "/phpmyadmin", &request, credentials).await?;

        Ok((Self::login_page().to_string(), 200))
    }
}

/// Collection of admin panel endpoints
pub struct AdminPanels;

impl AdminPanels {
    /// WordPress admin endpoint
    pub fn wordpress() -> WordPressAdmin {
        WordPressAdmin::new()
    }

    /// Generic admin panel endpoint
    pub fn generic() -> GenericAdmin {
        GenericAdmin
    }

    /// phpMyAdmin endpoint
    pub fn phpmyadmin() -> PhpMyAdmin {
        PhpMyAdmin
    }
}

/// API endpoint honeypots
pub struct ApiEndpoints;

impl ApiEndpoints {
    /// Users API endpoint
    pub fn users() -> Box<dyn HoneypotEndpoint> {
        Box::new(crate::honeypot::http::StaticEndpoint::new(
            "/api/v1/users",
            r#"{"users":[{"id":1,"username":"admin"},{"id":2,"username":"user"}]}"#,
            200,
            "api",
        ))
    }
}

/// Config file honeypot (honeytoken)
pub struct ConfigHoneypot;

#[async_trait::async_trait]
impl HoneypotEndpoint for ConfigHoneypot {
    fn path(&self) -> &'static str {
        "/config.json"
    }

    async fn handle(
        &self,
        ip: &str,
        headers: &[(String, String)],
        _body: Option<&str>,
        storage: Arc<dyn Storage>,
    ) -> Result<(String, u16)> {
        // This is a honeytoken - accessing it should trigger an alert
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == "user-agent")
            .map(|(_, v)| v.clone());

        let request = format!("GET /config.json\nUser-Agent: {:?}", user_agent);

        // Log with a special marker that this is a honeytoken
        log_attack(
            storage,
            ip,
            "honeytoken",
            "/config.json",
            &request,
            Some(("HONEYTOKEN_ACCESSED".to_string(), "ALERT".to_string())),
        )
        .await?;

        // Return fake credentials (these are not real!)
        let fake_config = r#"{
    "database": {
        "host": "db.internal.example.com",
        "username": "honeytoken_user",
        "password": "this_is_a_trap_do_not_use"
    },
    "api_keys": {
        "stripe": "sk_live_1234567890_honeytoken",
        "aws": "AKIAIOSFODNN7EXAMPLE"
    }
}"#;

        Ok((fake_config.to_string(), 200))
    }
}

impl Default for ConfigHoneypot {
    fn default() -> Self {
        Self
    }
}
