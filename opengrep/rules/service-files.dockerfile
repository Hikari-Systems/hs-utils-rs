# ruleid: alpine-rust-image
FROM rust:1-alpine AS builder
# ok: alpine-rust-image
FROM rust:1-bookworm AS builder
# ruleid: cargo-without-locked
RUN cargo build --release
# ok: cargo-without-locked
RUN cargo build --release --locked
# ok: cargo-without-locked
RUN cargo test --release --locked --test architecture
