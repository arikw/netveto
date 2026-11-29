# One-shot build image: Rust + MinGW, cross-compiles the Windows .exe on Linux.
FROM docker.io/library/rust:1.91-alpine
RUN apk add --no-cache mingw-w64-gcc musl-dev \
 && rustup target add x86_64-pc-windows-gnu
ENV CARGO_HOME=/app/.cargo-home
