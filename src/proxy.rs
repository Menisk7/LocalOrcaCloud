//! The client address of requests that come through a reverse proxy.

use axum::{
    extract::{ConnectInfo, FromRequestParts, Request},
    middleware::Next,
    response::Response,
};
use axum_client_ip::ClientIp;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::warn;

static WARNED: AtomicBool = AtomicBool::new(false);

/// Middleware that replaces the peer address in `ConnectInfo` with the address
/// from the configured `ClientIpSource`, keeping the peer when that has none.
pub async fn resolve(req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().copied();
    if let Some(ConnectInfo(peer)) = peer {
        match ClientIp::from_request_parts(&mut parts, &()).await {
            Ok(ClientIp(ip)) => {
                parts
                    .extensions
                    .insert(ConnectInfo(SocketAddr::new(ip, peer.port())));
            }
            Err(_) if !WARNED.swap(true, Ordering::Relaxed) => warn!(
                "LOC_CLIENT_IP_SOURCE found no client address in a request from {}; \
                 using that address instead. If that is your proxy, check that it sends \
                 the header LOC_CLIENT_IP_SOURCE names (this is only logged once)",
                peer.ip()
            ),
            Err(_) => {}
        }
    }
    next.run(Request::from_parts(parts, body)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, middleware::from_fn, routing::get};
    use axum_client_ip::ClientIpSource;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn seen(source: ClientIpSource, headers: &[(&str, &str)]) -> String {
        let app = Router::new()
            .route(
                "/",
                get(|ConnectInfo(a): ConnectInfo<SocketAddr>| async move { a.ip().to_string() }),
            )
            .layer(from_fn(resolve))
            .layer(source.into_extension());
        let mut req =
            Request::get("/").extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4000))));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn source_decides_the_client_address() {
        let xff = [("x-forwarded-for", "6.6.6.6, 1.1.1.1")];
        assert_eq!(seen(ClientIpSource::ConnectInfo, &xff).await, "10.0.0.1");
        assert_eq!(
            seen(ClientIpSource::RightmostXForwardedFor, &xff).await,
            "1.1.1.1"
        );
        assert_eq!(
            seen(ClientIpSource::XRealIp, &[("x-real-ip", "2.2.2.2")]).await,
            "2.2.2.2"
        );
        assert_eq!(
            seen(ClientIpSource::RightmostXForwardedFor, &[]).await,
            "10.0.0.1"
        );
    }
}
