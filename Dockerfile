# Multi-stage ultra-lightweight static MUSL build (~1.5-2 MB final container image)
FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --target x86_64-unknown-linux-musl

FROM scratch
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/litecore /litecore
EXPOSE 8080 5432
ENTRYPOINT ["/litecore"]
CMD ["--data-dir", "/data", "--http", "0.0.0.0:8080", "--pg", "0.0.0.0:5432"]
