# syntax=docker/dockerfile:1
# Build from the repository root: podman build -f azredit/Dockerfile -t azredit .
FROM rust:1.100.0-bookworm AS redis
WORKDIR /redis
COPY . .
# One make in src: two targets from the top level build Lua twice at once.
RUN make -s -C src -j"$(nproc)" BUILD_TLS=yes MALLOC=libc redis-server redis-cli

FROM rust:1.100.0-bookworm AS checker
WORKDIR /checker
COPY azredit/token-checker ./
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates openssl \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o 65532 -g 65532 /data /trust /run/azredit
COPY --from=redis /redis/src/redis-server /redis/src/redis-cli /usr/local/bin/
COPY --from=redis /redis/COPYING /usr/share/licenses/redis/COPYING
COPY --from=checker /checker/target/release/azredit-token-checker /usr/local/bin/
COPY --chmod=755 azredit/entrypoint.sh /usr/local/bin/azredit
USER 65532:65532
WORKDIR /data
EXPOSE 6380
ENTRYPOINT ["azredit"]
