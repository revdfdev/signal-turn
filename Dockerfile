FROM rust:1.93-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*

# Cache dependency builds before copying source
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -s /usr/sbin/nologin signalturn
COPY --from=builder /app/target/release/signal-turn /usr/local/bin/signal-turn
USER signalturn

EXPOSE 8080/tcp
ENTRYPOINT ["/usr/local/bin/signal-turn"]
CMD ["--bind", "0.0.0.0", "--port", "8080"]
