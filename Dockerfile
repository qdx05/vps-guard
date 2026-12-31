FROM --platform=$BUILDPLATFORM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS deps
ARG TARGETARCH
COPY requirements.txt /tmp/
RUN set -eu; case "$TARGETARCH" in arm64) a=aarch64;; amd64) a=x86_64;; *) exit 1;; esac; \
    python -m pip install --disable-pip-version-check --no-cache-dir --no-compile \
    --only-binary=:all: --require-hashes --target=/deps \
    --platform manylinux_2_28_$a --platform manylinux_2_17_$a --platform manylinux2014_$a \
    -r /tmp/requirements.txt

FROM --platform=$BUILDPLATFORM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS city
ADD --checksum=sha256:9132063b8ee6030cc1652a05f9523b940076f7f44bfd254ca6e47fb2a3953475 https://registry.npmjs.org/@ip-location-db/dbip-city-mmdb/-/dbip-city-mmdb-2.3.2026060513.tgz /tmp/city.tgz
RUN mkdir /geo && tar -xzf /tmp/city.tgz --strip-components=1 -C /geo package/dbip-city-ipv4.mmdb package/dbip-city-ipv6.mmdb package/DBIP-LICENSE && chmod 644 /geo/*

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
LABEL org.opencontainers.image.title="VPS Guard" \
      org.opencontainers.image.source="https://github.com/qdx05/vps-guard"
COPY --from=deps /deps/ /usr/local/lib/python3.13/site-packages/
COPY --from=city /geo/ /opt/guard/geo/
COPY src/ /opt/guard/
ENTRYPOINT ["python3","-B","-u","/opt/guard/run.py"]
