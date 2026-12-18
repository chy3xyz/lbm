//! P2-1: authenticated registry service over HTTP (ADR-024).

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use common::*;
use lbm_registry_service::{ServiceConfig, ServiceConfigFile, TenantConfig};

fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("server did not start on port {port}");
}

fn request(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    wait_for_port(port);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("server accepts connections");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let auth = token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    let message = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(message.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn json_text(body: &str, key: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(body).expect("JSON response");
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string()
}

#[test]
fn registry_service_authenticates_and_serves_module_lifecycle() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("free port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dir = std::env::temp_dir().join(format!("lbm-p2-service-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let token_digest = lbm_hash::sha256(b"secret-token").to_hex();
    let config = ServiceConfig::from_file(&ServiceConfigFile {
        listen: format!("127.0.0.1:{port}"),
        data_dir: dir.to_string_lossy().into_owned(),
        retention_records: Some(8),
        tenants: vec![TenantConfig {
            id: "team-a".into(),
            token_sha256: token_digest,
            role: "write".into(),
            max_modules: 4,
            max_module_bytes: 1 << 20,
        }],
    })
    .expect("valid config");
    std::thread::spawn(move || lbm_registry_service::serve(config).expect("server runs"));

    let (status, _) = request(port, "GET", "/healthz", None, "");
    assert_eq!(status, 200);
    let (status, _) = request(port, "GET", "/v1/modules", None, "");
    assert_eq!(status, 401);
    let token = Some("secret-token");

    let bytes = fixture_bytes("arithmetic");
    let body = format!(
        "{{\"name\":\"arithmetic-service\",\"module_hex\":\"{}\"}}",
        hex::encode(&bytes)
    );
    let (status, response) = request(port, "POST", "/v1/modules", token, &body);
    assert_eq!(status, 201, "register: {response}");
    let hash = json_text(&response, "module_hash");
    assert_eq!(hash, FIXTURE_ARITHMETIC_HASH);

    let (status, response) = request(port, "GET", "/v1/modules", token, "");
    assert_eq!(status, 200);
    assert!(response.contains("arithmetic-service"));

    let (status, response) = request(
        port,
        "POST",
        &format!("/v1/modules/{hash}/instantiate"),
        token,
        "{}",
    );
    assert_eq!(status, 200, "instantiate: {response}");

    let (status, response) = request(
        port,
        "POST",
        &format!("/v1/modules/{hash}/revoke"),
        token,
        "{\"reason\":\"superseded\"}",
    );
    assert_eq!(status, 200, "revoke: {response}");
    let (status, _) = request(
        port,
        "POST",
        &format!("/v1/modules/{hash}/instantiate"),
        token,
        "{}",
    );
    assert_eq!(status, 400, "revoked module cannot be instantiated");

    let (status, response) = request(port, "GET", "/v1/audit", token, "");
    assert_eq!(status, 200);
    assert!(response.contains("/v1/modules"));
    let _ = std::fs::remove_dir_all(&dir);
}
