---
description: Run Pre-Merge Adversarial /council with mandatory local FOPS_EGRESS_AUDIT=1 secret/PII scrubber
---

Step 1 (Always Free, Zero-Egress Local Preview — `FOPS_OFFLINE_ONLY=1` default):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_egress_council.py" --repo .
```

Show the user the exact `egress_manifest` (`egress_bytes`, `redactions_total`, `redaction_categories`, `sha256_redacted_payload`). ONLY after explicit user confirmation, run with `FOPS_OFFLINE_ONLY=0` and `--allow-egress` to dispatch the scrubbed diff to the 4-family adversarial Council and return a concise `<600`-token consensus/dissent receipt.
