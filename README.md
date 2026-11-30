# AuthLens - Secure Email Authentication Gateway

Toolkit that implements and verifies **SPF, DKIM and DMARC**, with a trust-scoring header analyzer.

## What makes it different
- **Trust score (0-100)** with plain-English findings, not just pass/fail
- **Alignment checks** (SPF/DKIM vs From) - the core of DMARC, often skipped
- **Reply-To mismatch detection** for phishing
- **Phased DMARC rollout generator**: `monitor -> quarantine (pct=25) -> reject`
- **DNS linter** for live domains (weak `~all`, missing `rua`, monitor-only policy)
- CLI **and** web UI

## Setup
    pip install -r requirements.txt

## Workflow
    python authlens.py keygen example.com --selector s1          # RSA-2048 key + DNS TXT
    python authlens.py zone example.com --ip 203.0.113.5 --dkim-txt "<TXT from keygen>" --phase monitor
    python authlens.py sign mail.eml example.com --key keys/s1.private.pem > signed.eml
    python authlens.py verify signed.eml                         # needs DNS record published
    python authlens.py check example.com --selector s1           # lint live DNS
    python authlens.py analyze samples/spoofed.txt               # header analysis
    python app.py                                                # web UI at :5000

## DMARC rollout
1. `phase monitor` (p=none) - collect rua reports, confirm alignment
2. `phase quarantine` (pct=25) - partial enforcement
3. `phase reject` - full enforcement

## Layered defense
SPF authorizes sending IPs -> DKIM proves message integrity -> DMARC ties both to the visible From domain and sets policy.

## Notes
Private keys are written with 0600 permissions; never commit `keys/`.
