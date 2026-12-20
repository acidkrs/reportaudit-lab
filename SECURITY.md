# Security Policy

## Supported versions

| Version | Supported          | End of security support |
|---------|--------------------|-------------------------|
| 1.x     | :white_check_mark: | 2031-10-31              |
| < 1.0   | :x:                | —                       |

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub to [report the vulnerability privately](https://github.com/acidkrs/reportaudit-lab/security/advisories/new).

Include the affected version, steps to reproduce the issue, the impact you observed and, if you have one, a suggested fix.

## What to expect

- We will acknowledge your report within **3 business days**.
- We will provide an initial assessment within **10 business days**.
- We aim to release a fix and publish a security advisory within **90 days**.
- We will credit you in the advisory unless you prefer otherwise.

## Safe harbour

We will not take legal action against researchers who act in good faith, avoid privacy violations and service disruption, and give us reasonable time to fix the issue before disclosing it.

## Verifying our releases

Every release includes a CycloneDX SBOM, SHA-256 checksums and Sigstore-signed provenance attestations.

To verify a download, run the following commands from the directory containing the release files and `SHA256SUMS`. Set `VERSION` to the version you downloaded.

```bash
VERSION="1.0.0"

sha256sum -c SHA256SUMS

gh attestation verify "reportaudit-${VERSION}.tar.gz" \
    --repo acidkrs/reportaudit-lab
```

Releases 1.0.0 and 1.0.1 were signed before the repository was renamed from `acidkrs/supply_chain`. Verify them with `--repo acidkrs/supply_chain`, the identity recorded in their Sigstore certificates.
