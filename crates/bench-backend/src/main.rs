//! Minimal hello-world HTTP backend used as a benchmarking fixture.
//!
//! The server listens on `127.0.0.1:9000` (overridable via the `BENCH_BACKEND_ADDR`
//! environment variable) and replies to every request with a fixed
//! `Hello, World!` body. It speaks both HTTP/1.1 and HTTP/2 cleartext
//! via hyper's `auto::Builder` so it can stand in as the upstream for
//! either protocol without TLS overhead.

use std::{convert::Infallible, env, error::Error};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{service::service_fn, Request, Response};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::net::TcpListener;

async fn hello(
    _request: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::new(Full::new(Bytes::from_static(
        b"Hello, World!",
    ))))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() -> Result<(), Box<dyn Error>> {
    let address = env::var("BENCH_BACKEND_ADDR").unwrap_or_else(|_| "127.0.0.1:9000".to_string());
    let listener = TcpListener::bind(&address).await?;
    println!("bench-backend listening on http://{address}");

    loop {
        let (stream, _peer) = listener.accept().await?;

        // Optimize TCP settings, removing the delay and setting the TTL to 64
        let _ = stream.set_nodelay(true);
        let _ = stream.set_ttl(64);

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let builder = auto::Builder::new(TokioExecutor::new());
            if let Err(error) = builder.serve_connection(io, service_fn(hello)).await {
                eprintln!("connection error: {error}");
            }
        });
    }
}
