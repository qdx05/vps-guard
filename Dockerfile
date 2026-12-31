FROM --platform=$BUILDPLATFORM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS deps
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check --no-compile \
    --require-hashes --only-binary=:all: --platform any --no-deps \
    --target /deps -r /tmp/requirements.txt && python3 -B -c "import sys; sys.path.insert(0,'/deps'); import uvicorn, h11, click"

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
LABEL org.opencontainers.image.title="VPS Guard" \
      org.opencontainers.image.source="https://github.com/qdx05/vps-guard"
COPY --from=deps /deps/ /usr/local/lib/python3.13/site-packages/
COPY src/ /opt/guard/
ENTRYPOINT ["python3","-B","-u","/opt/guard/run.py"]
