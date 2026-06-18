//! TCP Protocol Handler for Cloudflare Spectrum
//!
//! This binary runs in Cloudflare Containers and handles TCP protocols
//! (FTP, SSH, Telnet) proxied by Spectrum. It pushes events to the
//! Workers API for storage in D1.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

// Ports to listen on (proxied by Spectrum)
const TCP_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (110, "pop3"),
    (143, "imap"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5432, "postgresql"),
    (6379, "redis"),
    (8080, "http-proxy"),
];

/// Event structure for API
#[derive(Debug, serde::Serialize)]
struct AttackEvent {
    timestamp: String,
    ip: String,
    service: String,
    port: u16,
    request: String,
    username: Option<String>,
    password: Option<String>,
    payload: Option<String>,
}

/// API client for pushing events
struct ApiClient {
    client: reqwest::Client,
    api_url: String,
    api_key: String,
}

impl ApiClient {
    fn new(api_url: String, api_key: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("Failed to build HTTP client");

        Self { client, api_url, api_key }
    }

    async fn push_event(&self, event: &AttackEvent) -> Result<()> {
        let url = format!("{}/api/ingest", self.api_url);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .json(event)
            .send()
            .await
            .context("Failed to send event to API")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!("API error: {} - {}", status, body));
        }

        debug!("Event pushed successfully");
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    info!("Starting TCP Spectrum Handler...");

    let api_url = std::env::var("HONEYPOT_API_URL")
        .unwrap_or_else(|_| "http://localhost:8787".to_string());
    let api_key = std::env::var("HONEYPOT_API_KEY").unwrap_or_default();

    info!("API URL: {}", api_url);

    let api_client = Arc::new(ApiClient::new(api_url, api_key));
    let mut handles = vec![];

    for (port, service) in TCP_PORTS {
        let port = *port;
        let service = service.to_string();
        let api_client = api_client.clone();

        let handle = tokio::spawn(async move {
            if let Err(e) = start_listener(port, &service, api_client).await {
                warn!("Listener on port {} failed: {}", port, e);
            }
        });

        handles.push(handle);
    }

    info!("Started {} TCP listeners", TCP_PORTS.len());

    for handle in handles {
        let _ = handle.await;
    }

    Ok(())
}

async fn start_listener(port: u16, service: &str, api_client: Arc<ApiClient>) -> Result<()> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to port {}", port))?;

    info!("{} listener started on port {}", service.to_uppercase(), port);

    let banner = get_banner(service);

    loop {
        let (socket, peer_addr) = listener
            .accept()
            .await
            .context("Failed to accept connection")?;

        let service = service.to_string();
        let banner = banner.clone();
        let api_client = api_client.clone();

        tokio::spawn(async move {
            let ip = peer_addr.ip().to_string();
            debug!("New {} connection from {}", service, ip);

            if let Err(e) = handle_connection(socket, &ip, port, &service, &banner, api_client).await {
                debug!("Connection handler error: {}", e);
            }
        });
    }
}

async fn handle_connection(
    mut socket: TcpStream,
    ip: &str,
    port: u16,
    service: &str,
    banner: &str,
    api_client: Arc<ApiClient>,
) -> Result<()> {
    if !banner.is_empty() {
        socket.write_all(banner.as_bytes()).await?;
    }

    let (request, username, password, payload) = match service {
        "ftp" => handle_ftp(&mut socket, ip).await?,
        "telnet" => handle_telnet(&mut socket, ip).await?,
        _ => handle_generic(&mut socket, ip, service).await?,
    };

    let event = AttackEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        ip: ip.to_string(),
        service: service.to_string(),
        port,
        request,
        username,
        password,
        payload: payload.map(|p| base64::engine::general_purpose::STANDARD.encode(&p)),
    };

    if let Err(e) = api_client.push_event(&event).await {
        error!("Failed to push event: {}", e);
    }

    Ok(())
}

async fn handle_ftp(
    socket: &mut TcpStream,
    ip: &str,
) -> Result<(String, Option<String>, Option<String>, Option<Vec<u8>>)> {
    let mut username = String::new();
    let mut password = String::new();
    let mut commands = Vec::new();

    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(30), socket.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                let data = String::from_utf8_lossy(&buf[..n]);
                commands.push(data.to_string());

                for line in data.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }

                    if line.to_uppercase().starts_with("USER ") {
                        username = line[5..].to_string();
                        socket.write_all(b"331 Password required\r\n").await?;
                    } else if line.to_uppercase().starts_with("PASS ") {
                        password = line[5..].to_string();
                        socket.write_all(b"230 Login successful\r\n").await?;
                        return Ok((
                            format!("FTP login from {}", ip),
                            Some(username),
                            Some(password),
                            Some(commands.join("\n").into_bytes()),
                        ));
                    } else if line.to_uppercase().starts_with("QUIT") {
                        socket.write_all(b"221 Goodbye\r\n").await?;
                        return Ok((
                            format!("FTP from {}", ip),
                            if username.is_empty() { None } else { Some(username.clone()) },
                            None,
                            Some(commands.join("\n").into_bytes()),
                        ));
                    } else {
                        socket.write_all(b"502 Command not implemented\r\n").await?;
                    }
                }
            }
            _ => break,
        }
    }

    Ok((
        format!("FTP from {}", ip),
        if username.is_empty() { None } else { Some(username) },
        None,
        Some(commands.join("\n").into_bytes()),
    ))
}

async fn handle_telnet(
    socket: &mut TcpStream,
    ip: &str,
) -> Result<(String, Option<String>, Option<String>, Option<Vec<u8>>)> {
    let mut username = String::new();
    let mut password = String::new();
    let mut payload = Vec::new();

    socket.write_all(b"\r\nUbuntu 20.04 LTS\r\n\r\nlogin: ").await?;

    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(30), socket.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                payload.extend_from_slice(&buf[..n]);
                let data = String::from_utf8_lossy(&buf[..n]);

                if username.is_empty() {
                    username = data.trim().to_string();
                    socket.write_all(b"\r\nPassword: ").await?;
                } else if password.is_empty() {
                    password = data.trim().to_string();
                    socket.write_all(b"\r\nLogin incorrect\r\n\r\nlogin: ").await?;
                    return Ok((
                        format!("Telnet from {}", ip),
                        Some(username),
                        Some(password),
                        Some(payload),
                    ));
                }
            }
            _ => break,
        }
    }

    Ok((
        format!("Telnet from {}", ip),
        if username.is_empty() { None } else { Some(username) },
        None,
        Some(payload),
    ))
}

async fn handle_generic(
    socket: &mut TcpStream,
    ip: &str,
    service: &str,
) -> Result<(String, Option<String>, Option<String>, Option<Vec<u8>>)> {
    let mut buf = [0u8; 4096];
    let mut payload = Vec::new();

    match tokio::time::timeout(Duration::from_secs(30), socket.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            payload.extend_from_slice(&buf[..n]);
        }
        _ => {}
    }

    let response = format!("{} server ready\r\n", service);
    socket.write_all(response.as_bytes()).await?;

    Ok((
        format!("{} from {}", service, ip),
        None,
        None,
        Some(payload),
    ))
}

fn get_banner(service: &str) -> &'static str {
    match service {
        "ftp" => "220 FTP Server ready.\r\n",
        "smtp" => "220 mail.example.com ESMTP\r\n",
        "pop3" => "+OK POP3 server ready\r\n",
        "imap" => "* OK IMAP4rev1 Service Ready\r\n",
        "redis" => "-ERR unknown command\r\n",
        _ => "",
    }
}
