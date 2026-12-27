FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/nguyenthanhnhatphat/vibecodesecurity" \
      org.opencontainers.image.description="Hybrid static + AI security scanner for web, API, SaaS, AI/MCP, and APK/IPA mobile apps." \
      org.opencontainers.image.licenses="MIT"

WORKDIR /opt/vibecodesecurity

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY rules ./rules
COPY skills ./skills

RUN pip install --no-cache-dir --no-build-isolation . \
    && useradd --create-home --shell /usr/sbin/nologin appuser

WORKDIR /workspace
USER appuser

ENTRYPOINT ["vibecodesecurity"]
CMD ["scan", "."]
