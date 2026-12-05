# syntax=docker/dockerfile:1
FROM rust:1.99-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

# Dependency-caching layer: build the dependency graph against a stub crate
# so source edits do not re-compile every dependency.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
 && echo 'fn main() {}' > src/main.rs \
 && echo '' > src/lib.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/localorcacloud target/release/deps/localorcacloud* \
          target/release/.fingerprint/localorcacloud-*

COPY src ./src
RUN cargo build --release --locked \
 && mkdir /data-empty

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /src/target/release/localorcacloud /localorcacloud
# Distroless has no shell: ship the (empty) mount point, owned by the nonroot user.
COPY --from=builder --chown=65532:65532 /data-empty /data
ENV LOC_DATA=/data
USER 65532
VOLUME /data
EXPOSE 8443 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/localorcacloud","healthcheck"]
ENTRYPOINT ["/localorcacloud"]
CMD ["serve"]
