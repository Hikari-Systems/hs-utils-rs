# ok: dockerfile-stub-without-touch
RUN mkdir src && echo 'fn main() {}' > src/main.rs
RUN find src -name '*.rs' -exec touch {} +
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
# Last, as the rule looks for a touch anywhere below the stub.
# ruleid: dockerfile-stub-without-touch
RUN mkdir src && echo 'fn main() {}' > src/main.rs
COPY src ./src
