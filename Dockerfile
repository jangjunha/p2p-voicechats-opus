# Multi-stage build → small runtime image for cheap self-hosting.
# SQLite is statically bundled into the binary (rusqlite "bundled"), so the
# runtime image needs no database packages.
FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release -p p2pvc-server

FROM debian:bookworm-slim
RUN useradd --create-home --user-group app \
    && mkdir /data && chown app:app /data
COPY --from=builder /app/target/release/p2pvc-server /usr/local/bin/p2pvc-server
USER app
ENV P2PVC_BIND=0.0.0.0:8080 \
    P2PVC_DB=/data/p2pvc.db
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["p2pvc-server"]
