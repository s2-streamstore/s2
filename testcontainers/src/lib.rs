#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

use std::time::Duration;

use s2_sdk::{
    S2, S2Config, S2Endpoints,
    error::{RequestError, ValidationError},
};
use testcontainers::{
    ContainerAsync, ContainerRequest, GenericImage, ImageExt, TestcontainersError,
    core::IntoContainerPort, runners::AsyncRunner,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout},
};

/// Image repository for the S2 Docker image.
pub const IMAGE: &str = "ghcr.io/s2-streamstore/s2";
/// Default S2 image tag.
pub const DEFAULT_TAG: &str = env!("CARGO_PKG_VERSION");
/// Port exposed by s2-lite.
pub const PORT: u16 = 80;
/// Default access token used by [`S2Lite::client`].
pub const DEFAULT_ACCESS_TOKEN: &str = "ignored";

const HEALTH_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(100);
const HEALTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors from s2-testcontainers helpers.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Error from Testcontainers.
    #[error("testcontainers error: {0}")]
    Testcontainers(#[from] TestcontainersError),
    /// Request error from the S2 SDK.
    #[error("s2 sdk request error: {0}")]
    Request(#[from] RequestError),
    /// S2 endpoint or resource name validation error.
    #[error("validation error: {0}")]
    Validation(#[from] ValidationError),
    /// s2-lite did not become healthy before the startup timeout.
    #[error("s2-lite did not become healthy at {endpoint}")]
    NotHealthy {
        /// Endpoint that did not become healthy.
        endpoint: String,
    },
}

/// Running s2-lite Testcontainers instance.
#[derive(Debug)]
pub struct S2Lite {
    container: ContainerAsync<GenericImage>,
    endpoint: String,
    endpoints: S2Endpoints,
    client: S2,
}

impl S2Lite {
    /// Start s2-lite with the default image tag.
    pub async fn start() -> Result<Self> {
        Self::start_with(DEFAULT_TAG).await
    }

    /// Start s2-lite with a specific image tag.
    pub async fn start_with(tag: impl Into<String>) -> Result<Self> {
        let container = s2_lite_image_with_tag(tag).start().await?;
        let host = container.get_host().await?;
        let port = container.get_host_port_ipv4(PORT).await?;
        let authority = format!("{host}:{port}");
        let endpoint = format!("http://{authority}");

        wait_until_healthy(&authority, &endpoint).await?;

        let endpoints = S2Endpoints::single(&endpoint)?;
        let client =
            S2::new(S2Config::new(DEFAULT_ACCESS_TOKEN).with_endpoints(endpoints.clone()))?;

        Ok(Self {
            container,
            endpoint,
            endpoints,
            client,
        })
    }

    /// Return the mapped HTTP endpoint for this s2-lite instance.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Build an [`S2Config`] for this s2-lite instance with the provided access token.
    pub fn config(&self, access_token: impl Into<String>) -> S2Config {
        S2Config::new(access_token).with_endpoints(self.endpoints.clone())
    }

    /// Return an [`S2`] client for this s2-lite instance.
    #[must_use]
    pub fn client(&self) -> S2 {
        self.client.clone()
    }

    /// Return the underlying Testcontainers container.
    #[must_use]
    pub fn container(&self) -> &ContainerAsync<GenericImage> {
        &self.container
    }
}

/// Return the default S2 Docker [`GenericImage`].
pub fn s2_image() -> GenericImage {
    s2_image_with_tag(DEFAULT_TAG)
}

/// Return an S2 Docker [`GenericImage`] with a specific tag.
pub fn s2_image_with_tag(tag: impl Into<String>) -> GenericImage {
    GenericImage::new(IMAGE.to_string(), tag.into())
}

/// Return the default S2 Docker [`ContainerRequest`] configured to run `s2 lite`.
pub fn s2_lite_image() -> ContainerRequest<GenericImage> {
    s2_lite_image_with_tag(DEFAULT_TAG)
}

/// Return an S2 Docker [`ContainerRequest`] with a specific tag configured to run `s2 lite`.
pub fn s2_lite_image_with_tag(tag: impl Into<String>) -> ContainerRequest<GenericImage> {
    s2_image_with_tag(tag)
        .with_exposed_port(PORT.tcp())
        .with_cmd(["lite"])
}

/// Build an [`S2Config`] wired to use an endpoint for both account and basin APIs.
pub fn s2_config_for_endpoint(
    endpoint: impl AsRef<str>,
    access_token: impl Into<String>,
) -> Result<S2Config> {
    let endpoints = S2Endpoints::single(endpoint.as_ref())?;
    Ok(S2Config::new(access_token).with_endpoints(endpoints))
}

async fn wait_until_healthy(authority: &str, endpoint: &str) -> Result<()> {
    wait_until_healthy_with(
        authority,
        endpoint,
        HEALTH_TIMEOUT,
        HEALTH_POLL_INTERVAL,
        HEALTH_REQUEST_TIMEOUT,
    )
    .await
}

async fn wait_until_healthy_with(
    authority: &str,
    endpoint: &str,
    total_timeout: Duration,
    poll_interval: Duration,
    request_timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + total_timeout;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::NotHealthy {
                endpoint: endpoint.to_string(),
            });
        }

        let attempt_timeout = request_timeout.min(deadline - now);
        if let Ok(Ok(true)) = timeout(attempt_timeout, probe_health(authority)).await {
            return Ok(());
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(Error::NotHealthy {
                endpoint: endpoint.to_string(),
            });
        }

        sleep(poll_interval.min(deadline - now)).await;
    }
}

async fn probe_health(authority: &str) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(authority).await?;
    let request = format!("GET /health HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;

    let mut buf = [0u8; 256];
    let mut len = 0;
    while len < buf.len() {
        let n = stream.read(&mut buf[len..]).await?;
        if n == 0 {
            break;
        }
        len += n;
        if buf[..len].contains(&b'\n') {
            break;
        }
    }

    Ok(is_success_status_line(&buf[..len]))
}

fn is_success_status_line(response: &[u8]) -> bool {
    let Some(line_end) = response.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let line = response[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&response[..line_end]);
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut parts = line.split(' ');
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(status) = parts.next() else {
        return false;
    };
    (version == "HTTP/1.1" || version == "HTTP/1.0")
        && status.len() == 3
        && status.bytes().all(|b| b.is_ascii_digit())
        && matches!(status.parse::<u16>(), Ok(200..=299))
}

#[cfg(test)]
mod tests {
    use s2_sdk::types::{BasinName, StreamName};
    use testcontainers::Image;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn parses_http_health_status_lines() {
        assert!(is_success_status_line(b"HTTP/1.1 200 OK\r\n\r\nOK"));
        assert!(is_success_status_line(b"HTTP/1.1 200\r\n"));
        assert!(is_success_status_line(b"HTTP/1.0 204 No Content\r\n"));
        assert!(!is_success_status_line(
            b"HTTP/1.1 503 Service Unavailable\r\n"
        ));
        assert!(!is_success_status_line(b"HTTP/1.1 404 Not Found\r\n"));
        assert!(!is_success_status_line(b"HTTP/1.1 200"));
        assert!(!is_success_status_line(b"HTTP/1.1 200OK\r\n"));
        assert!(!is_success_status_line(b"HTTP/1.1  200 OK\r\n"));
        assert!(!is_success_status_line(b"HTTP/1.1 +200 OK\r\n"));
        assert!(!is_success_status_line(b"NOT_HTTP 200 OK\r\n"));
        assert!(!is_success_status_line(b""));
    }

    async fn read_http_request(socket: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF before end of HTTP request");
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn wait_until_healthy_retries_until_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let authority = addr.to_string();
        let endpoint = format!("http://{authority}");

        let server = tokio::spawn(async move {
            // First probe: 503 Service Unavailable.
            let (mut socket, _) = listener.accept().await.unwrap();
            let req_text = read_http_request(&mut socket).await;
            assert!(req_text.starts_with("GET /health HTTP/1.1\r\n"));
            assert!(req_text.contains(&format!("Host: {addr}\r\n")));
            socket
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            drop(socket);

            // Second probe: fragmented 200 OK across two writes.
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 ").await.unwrap();
            sleep(Duration::from_millis(10)).await;
            socket
                .write_all(b"200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        wait_until_healthy_with(
            &authority,
            &endpoint,
            Duration::from_secs(2),
            Duration::from_millis(10),
            Duration::from_millis(500),
        )
        .await
        .unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn wait_until_healthy_times_out_when_unhealthy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let authority = addr.to_string();
        let endpoint = format!("http://{authority}");

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut req = [0u8; 256];
                let _ = socket.read(&mut req).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let err = wait_until_healthy_with(
            &authority,
            &endpoint,
            Duration::from_millis(60),
            Duration::from_millis(10),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::NotHealthy { endpoint: ref ep } if ep == &endpoint));

        server.abort();
    }

    #[test]
    fn s2_image_defaults_to_versioned_docker_image() {
        let image = s2_image_with_tag("test-tag");

        assert_eq!(image.name(), IMAGE);
        assert_eq!(image.tag(), "test-tag");
        assert!(image.expose_ports().is_empty());
    }

    #[test]
    fn s2_lite_image_defaults_to_lite_command() {
        let request = s2_lite_image_with_tag("test-tag");

        assert_eq!(request.image().name(), IMAGE);
        assert_eq!(request.image().tag(), "test-tag");
        assert_eq!(request.image().expose_ports(), &[PORT.tcp()]);
        assert_eq!(request.cmd().collect::<Vec<_>>(), ["lite"]);
    }

    #[tokio::test]
    async fn config_uses_same_endpoint_for_account_and_basin() {
        let config = s2_config_for_endpoint("http://localhost:8080", "ignored").unwrap();

        S2::new(config).unwrap();
    }

    #[tokio::test]
    async fn starts_s2_lite_and_ensures_resources() {
        let s2 = S2Lite::start().await.unwrap();

        let client = s2.client();
        S2::new(s2.config(DEFAULT_ACCESS_TOKEN)).unwrap();
        let basin_name = "test-basin".parse::<BasinName>().unwrap();
        let basin_out = client.ensure_basin(basin_name.clone()).await.unwrap();
        assert!(matches!(
            basin_out,
            s2_sdk::types::EnsureOutput::Created(info) if info.name == basin_name
        ));

        let basin = client.basin(basin_name.clone());
        let stream_name = "test-stream".parse::<StreamName>().unwrap();
        let stream_out = basin.ensure_stream(stream_name.clone()).await.unwrap();
        assert!(matches!(
            stream_out,
            s2_sdk::types::EnsureOutput::Created(info) if info.name == stream_name
        ));
    }
}
