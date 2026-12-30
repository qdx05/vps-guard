FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
LABEL org.opencontainers.image.title="VPS Guard" \
      org.opencontainers.image.source="https://github.com/qdx05/vps-guard"
COPY src/ /opt/guard/
ENTRYPOINT ["python3","-B","-u","/opt/guard/run.py"]
