# DLP and Data Classification Design (`core/dlp.py`)

## Classification Levels
1. `PUBLIC`: Default level when no sensitive patterns match.
2. `INTERNAL`: Internal document/workspace markers (`INTERNAL_ONLY`, `INTERNAL_DOC`, `DO_NOT_DISTRIBUTE`) or custom `INTERNAL` patterns.
3. `CONFIDENTIAL`: JWTs, US SSNs, Luhn-validated payment card numbers, or custom `CONFIDENTIAL` patterns.
4. `SECRET`: AWS Access Key IDs (`AKIA...`), GitHub tokens (`gh[pousr]_...`), API secret keys (`sk-...`), Slack tokens (`xox...`), and PEM private key headers.

## Enforcement & Redaction
- `PolicyEngine` runs `DlpScanner` recursively over nested JSON structures (`dict`, `list`, `str`) on outbound `scan_tools` (`http_post`, `send_email`, `run_shell`) **before** credential injection.
- Tenant policies may add `dlp.custom_patterns` with custom regexes and classifications.
- `CredentialVault.sanitize_arguments()` runs `DlpScanner` redaction alongside credential-key masking before writing `sanitized_args` to `audit_logs`, ensuring raw detected secrets are never persisted in audit logs or returned in error messages.

## Explicit Limitations
Deterministic regex + Luhn scanning reduces accidental credential and PII leakage, **but does not detect all possible sensitive information**. Unstructured prose, base64/hex/encrypted payloads, or proprietary formats not covered by configured rules require dedicated semantic/ML classifiers or pre-tokenized data boundaries.
