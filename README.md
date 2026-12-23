# placement-ztcg-internship

Isolated Security Lab for the **Placement.pk Cloud Security & DevSecOps
Internship** (Week 1 · Core Milestone).

This repo demonstrates three defensive foundations:

1. **Secret-scanning & repo hygiene** — `.gitignore` hardening plus a
   [gitleaks](https://github.com/gitleaks/gitleaks) config that blocks
   accidental `.env` files, PEM private keys, and bearer tokens before push.
2. **Governance** — a `SECURITY.md` vulnerability disclosure policy with
   clear scope boundaries, response SLA, and a coordinated disclosure path.
3. **Synthetic telemetry** — a deterministic generator that produces
   realistic auth/API security logs (normal baseline, auth failures
   including a brute-force burst, and IDOR probes) for SIEM practice.

All data is synthetic. No real users, credentials, or IP addresses are
used (IPs come from the RFC 5737 documentation ranges).

## Repository structure

```
.
├── .gitignore                  # blocks .env, *.pem, keys, credential stores
├── .gitleaks.toml              # secret-scanning rules (default + custom)
├── SECURITY.md                 # disclosure policy, scope, SLA
├── generate_logs.py            # deterministic synthetic log generator
├── docs/
│   └── branch-protection.md    # recommended branch protection settings
└── logs/
    └── sample_auth_logs.jsonl  # committed sample output (seed 42)
```

## Quick start (reproducible commands)

Requirements: Python 3.9+ (standard library only). Gitleaks is optional
but recommended.

```bash
# 1. Clone
git clone https://github.com/Aryan-804/placement-ztcg-internship.git
cd placement-ztcg-internship

# 2. Generate the sample logs (deterministic: same seed, same output)
python3 generate_logs.py --seed 42 --count 500 \
    --output logs/sample_auth_logs.jsonl

# 3. Verify determinism (should print nothing = identical files)
python3 generate_logs.py --seed 42 --count 500 --output /tmp/run2.jsonl
diff logs/sample_auth_logs.jsonl /tmp/run2.jsonl

# 4. Inspect the attack patterns in the sample
grep -c '"event_type":"auth_failure"' logs/sample_auth_logs.jsonl
grep '"event_type":"idor_probe"' logs/sample_auth_logs.jsonl | head

# 5. Scan the repo for secrets before pushing
gitleaks detect --config .gitleaks.toml --source . --verbose

# 6. (Optional) CSV output instead of JSON lines
python3 generate_logs.py --seed 7 --count 1000 --format csv \
    --output logs/sample_auth_logs.csv
```

## What the generator produces

| Event type | Share | Meaning |
|---|---|---|
| `auth_success` | ~35% of baseline | Normal login, MFA passed |
| `api_request` | ~55% of baseline | Authorized API reads (200) |
| `auth_failure` | ~12% total | Honest typos + one brute-force burst against `admin` from a single IP |
| `idor_probe` | ~8% | Sequential `/api/users/<id>` requests returning 403 (broken access control probing) |

Each event is one JSON object per line (JSONL), ready to ingest into a
SIEM (Splunk, Wazuh, Elastic) or to grep by hand:

```json
{"timestamp":"2026-12-21T11:17:04Z","event_type":"auth_failure","user":"admin","src_ip":"203.0.113.77","endpoint":"/auth/login","http_status":401,"user_agent":"python-requests/2.32.3","detail":"invalid password (attempt 7)"}
```

Detection ideas to practise on the sample:

- Alert when one `src_ip` produces ≥ 10 `auth_failure` events in 5 minutes.
- Alert when one user requests ≥ 5 distinct `/api/users/<id>` objects
  with `http_status` 403 in 10 minutes (IDOR enumeration).

## Secret-scanning & repo hygiene

- `.gitignore` blocks `.env*` (except `.env.example`), `*.pem`, `*.key`,
  SSH keys, credential JSON/YAML, token files, and local config overrides.
- `.gitleaks.toml` extends the gitleaks default ruleset with custom rules
  for **bearer tokens**, **PEM private key blocks**, and **env-style
  secret assignments** (`API_KEY=...`, `DB_PASSWORD=...`, etc.).
- The synthetic sample log and Markdown docs are allowlisted so the scan
  stays clean without weakening protection on real code/config.

Run before every push:

```bash
gitleaks protect --config .gitleaks.toml --staged --verbose
```

## Branch protection

Recommended settings for `main` are documented in
[`docs/branch-protection.md`](docs/branch-protection.md): pull requests
required, at least one approval, status checks (including gitleaks)
must pass, no force pushes, no branch deletion.

## Security policy

See [`SECURITY.md`](SECURITY.md) for scope, reporting instructions,
response SLA, and coordinated disclosure terms.

## Author

Muhammad Aryan — BS Cyber Security student, Gomal University, D.I. Khan.
GitHub: https://github.com/Aryan-804
