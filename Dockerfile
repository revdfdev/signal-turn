FROM rust:1.93-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/signal-turn /usr/local/bin/signal-turn

EXPOSE 8080/tcp
ENTRYPOINT ["/usr/local/bin/signal-turn"]
CMD ["--bind", "0.0.0.0", "--port", "8080"]
