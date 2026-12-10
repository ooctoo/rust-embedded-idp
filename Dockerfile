FROM node:22-bookworm-slim AS web-build
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    corepack enable && pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:bookworm AS rust-build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY examples/ examples/
COPY --from=web-build /src/web/dist /src/web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked \
        -p embedded-idp-app --bin embedded-idp-app \
        -p embedded-idp-storage-postgres --example bootstrap_local_postgres \
    && mkdir /out \
    && mv target/release/embedded-idp-app target/release/examples/bootstrap_local_postgres /out/ \
    && rm -rf target

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/ooctoo/rust-embedded-idp" \
      org.opencontainers.image.description="Embeddable Rust identity and access control module (reference host)" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 idp \
    && useradd --uid 10001 --gid 10001 --no-create-home idp \
    && install -d -m 0700 -o idp -g idp /var/lib/embedded-idp/keys \
    && install -m 0600 -o idp -g idp /dev/null /var/lib/embedded-idp/keys/.volume-owner
COPY --from=rust-build /out/embedded-idp-app /usr/local/bin/
COPY --from=rust-build /out/bootstrap_local_postgres /usr/local/bin/
COPY --chmod=0555 docker/entrypoint.sh /usr/local/bin/idp-entrypoint
USER 10001:10001
ENTRYPOINT ["idp-entrypoint"]
CMD ["serve"]
