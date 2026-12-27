FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
# Pre-cache dependency crates cleanly
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs && \
    if [ -f Cargo.lock ]; then cargo build --release --locked; else cargo build --release; fi && \
    rm -rf src
COPY src ./src
RUN touch src/main.rs && \
    if [ -f Cargo.lock ]; then cargo build --release --locked; else cargo build --release; fi

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && adduser --system --no-create-home --group aegis
WORKDIR /app
COPY --from=builder /app/target/release/hello-meko-backend /usr/local/bin/hello-meko-backend
USER aegis
ENV BACKEND_HOST=0.0.0.0
ENV PORT=8080
EXPOSE 8080
CMD ["hello-meko-backend"]
