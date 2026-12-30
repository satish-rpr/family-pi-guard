//! Tiny HTTP server for the block/success pages. The nft guard redirects
//! blocked kids' port‑80 traffic here (see adguard.rs ensure_nft_guard),
//! and the captive-portal splash redirects freshly authenticated kids
//! here too (after login). Runs on its own port (default 8089) with no
//! auth — it only ever serves these two static pages.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CLOSED_PAGE: &str = include_str!("../web/closed.html");
const WELCOME_PAGE: &str = include_str!("../web/welcome.html");

async fn serve_conn(mut sock: TcpStream, peer: SocketAddr) {
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req.split_whitespace().nth(1).unwrap_or("/");
    let body = if path.starts_with("/welcome") {
        WELCOME_PAGE.replace("__CLIENT_IP__", &peer.ip().to_string())
    } else {
        CLOSED_PAGE.to_string()
    };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
}

pub async fn run(port: u16) {
    if port == 0 {
        return;
    }
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("block page server on :{port} failed to start: {e}");
            return;
        }
    };
    tracing::info!("block page (Internet closed) listening on :{port}");
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                tokio::spawn(async move { serve_conn(sock, peer).await });
            }
            Err(e) => tracing::warn!("block page accept failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_have_message_and_cartoon() {
        assert!(CLOSED_PAGE.contains("Internet closed. That's it for today."));
        assert!(CLOSED_PAGE.contains("<svg"));
        assert!(WELCOME_PAGE.contains("Checking your connection"));
        assert!(WELCOME_PAGE.contains("__CLIENT_IP__"));
        assert!(WELCOME_PAGE.contains("generate_204"));
    }
}
