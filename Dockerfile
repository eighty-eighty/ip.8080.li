FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev openssl-dev
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release 2>/dev/null || true
COPY src/ src/
RUN cargo build --release --bin ip_8080_li && cp target/release/ip_8080_li /ip.8080.li

FROM alpine:latest
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /ip.8080.li .
EXPOSE 3000
CMD ["./ip.8080.li", "serve"]
