FROM rust:1-bookworm as builder

RUN apt-get update && apt-get install -y \
    build-essential \
    pkg-config \
    cmake \
    clang \
    libclang-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN cargo build --all-targets --release

FROM debian:bookworm-slim

EXPOSE 8443

ENV HOST=0.0.0.0
ENV PORT=8443

RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 tutti-proxy \
    && useradd --system --uid 10001 --gid tutti-proxy --home-dir /nonexistent --shell /usr/sbin/nologin tutti-proxy

COPY --from=builder /app/target/release/tutti-proxy /usr/local/bin/tutti-proxy

WORKDIR /usr/local/bin

USER tutti-proxy

CMD ["/usr/local/bin/tutti-proxy"]
