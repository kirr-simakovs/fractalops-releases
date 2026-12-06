# SPDX-License-Identifier: Apache-2.0
# Zero-egress non-root MCP server container for Glama.ai inspection & local stdio execution
# Digest-pinned python:3.12-slim OCI multi-arch index (verified 2026-12-07)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FOPS_OFFLINE_ONLY=1
WORKDIR /app
COPY core/ ./core/
COPY mcp-server/ ./mcp-server/
USER nobody
ENTRYPOINT ["python3", "-B", "mcp-server/fractalops_mcp_server.py"]
