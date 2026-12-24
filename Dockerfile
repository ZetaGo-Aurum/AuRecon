# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   docker build -t aurecon .
#   docker run -it --rm -v aurecon:/data aurecon
#   docker run --rm -v aurecon:/data -v "$PWD:/work" aurecon example.com -y -o report.html
#   docker run --rm -v aurecon:/data -p 127.0.0.1:7979:7979 aurecon serve --host 0.0.0.0
#
# A release brings the finished folders along (--build-context app=...), so the
# first two stages are skipped and nothing has to run on a foreign processor.

FROM rust:1-alpine AS engine
RUN apk add --no-cache linux-headers musl-dev
COPY engine /src
RUN cargo build --release --locked --manifest-path /src/Cargo.toml \
    && install -D /src/target/release/aurecon-engine /out/here/aurecon-engine

FROM python:3.14-slim AS app
ARG TARGETARCH
COPY . /src
COPY --from=engine /out /engines
RUN python /src/packaging/build.py folder --engines /engines --machine here --dist /made \
    && python -m compileall -q --invalidation-mode unchecked-hash /made/folder/lib \
    && mkdir /out && mv /made/folder "/out/$TARGETARCH"

FROM python:3.14-slim
ARG TARGETARCH
LABEL org.opencontainers.image.title="AuRecon" \
      org.opencontainers.image.description="Deep reconnaissance for web, network, WiFi, phone and people" \
      org.opencontainers.image.source="https://github.com/ZetaGo-Aurum/AuRecon" \
      org.opencontainers.image.licenses="GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0"
COPY --from=app /out/$TARGETARCH /opt/aurecon
ENV AURECON_HOME=/data PATH=/opt/aurecon/bin:/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8
VOLUME /data
WORKDIR /work
EXPOSE 7979
ENTRYPOINT ["aurecon"]
