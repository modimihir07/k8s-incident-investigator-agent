FROM python:3.11-slim

ARG KUBECTL_VERSION=v1.31.2

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" -o /usr/local/bin/kubectl \
    && chmod +x /usr/local/bin/kubectl \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY app/ /srv/app/
COPY mcp-server/ /srv/mcp-server/

RUN useradd --create-home --uid 10001 mcpuser
USER 10001

EXPOSE 8090
CMD ["python", "/srv/mcp-server/server.py", "--host", "0.0.0.0", "--port", "8090"]
