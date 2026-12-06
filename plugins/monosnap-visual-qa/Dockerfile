# SPDX-License-Identifier: Apache-2.0
# Digest-pinned python:3.12-slim OCI multi-arch index (verified 2026-12-07)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FOPS_OFFLINE_ONLY=1
WORKDIR /app
COPY scripts/ ./scripts/
USER nobody
ENTRYPOINT ["python3", "-B", "scripts/monosnap_visual_qa_mcp.py"]
