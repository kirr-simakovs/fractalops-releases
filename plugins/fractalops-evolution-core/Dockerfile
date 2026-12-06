# SPDX-License-Identifier: Apache-2.0
# Zero-egress non-root MCP server container for Glama.ai inspection & local stdio execution
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FOPS_OFFLINE_ONLY=1
WORKDIR /app
COPY core/ ./core/
COPY mcp-server/ ./mcp-server/
USER nobody
ENTRYPOINT ["python3", "-B", "mcp-server/fractalops_mcp_server.py"]
