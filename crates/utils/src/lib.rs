//! Shared utilities for the Tutti-Proxy reverse proxy server.
//!
//! This crate provides the core building blocks used by the proxy
//! binary: configuration loading, TLS setup, host-based routing,
//! upstream connection pooling, and the HTTP request forwarding
//! pipeline.

pub mod config;
pub mod exec;
pub mod proxy;
pub mod router;
pub mod tls;

pub use config::*;
pub use exec::*;
pub use proxy::*;
pub use router::*;
pub use tls::*;
