# Multi-stage minimal Docker image for Zurvan v0.1.0
FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p zurvan-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/zurvan /usr/local/bin/zurvan
ENTRYPOINT ["/usr/local/bin/zurvan"]
CMD ["version"]
