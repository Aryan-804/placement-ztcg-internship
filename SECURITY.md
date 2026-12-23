# Security Policy

This repository is an **isolated security lab** built for the Placement.pk
Cloud Security & DevSecOps Internship. It contains only synthetic data and
defensive tooling. Even so, it follows a real vulnerability disclosure
policy, because good habits start in the lab.

## Scope

**In scope**

- Code in this repository (`generate_logs.py` and any future lab scripts)
- Repository configuration (`.gitignore`, `.gitleaks.toml`, branch rules)
- Accidental exposure of any real credential in commits, issues, or PRs

**Out of scope**

- The synthetic log data itself (all users, IPs, and tokens are fake)
- Third-party services (GitHub, Placement.pk) — report those to the vendor
- Social engineering, phishing, or physical attacks against any person
- Denial-of-service testing of any kind

**Rules of engagement**

- Test only against this repository and your own local copy.
- Never use anything in this lab against a system you do not own or do
  not have written permission to test.
- Do not access, modify, or delete data that is not yours.

## Reporting a Vulnerability

Please report privately — **do not open a public issue** for a security
problem.

1. Preferred: GitHub **private vulnerability reporting**
   (repo → Security tab → "Report a vulnerability").
2. If that is unavailable, contact the maintainer through the GitHub
   profile linked in the README.

Include in your report:

- A clear description of the issue and its impact
- Steps to reproduce (commands, file names, commit hashes)
- Any proof-of-concept output (redact real secrets if you found one —
  report the location, never paste the secret itself)

## Response SLA

| Stage | Target time |
|---|---|
| Acknowledgement of report | Within 2 business days |
| Initial triage and severity rating | Within 5 business days |
| Fix for critical issues (e.g. exposed credential) | Within 14 days |
| Fix for other accepted issues | Within 30 days |
| Public disclosure | After fix is merged, coordinated with reporter |

If a real credential is ever exposed, it will be **revoked and rotated
immediately**, before any other step, and the exposure noted in the
commit history cleanup.

## Coordinated Disclosure

- We follow coordinated disclosure: please give us the SLA window above
  to fix the issue before publishing details.
- Reporters acting in good faith within this scope will not face legal
  action from the maintainer (safe harbor).
- With your permission, we will credit you in the fix commit / release
  notes.

## Supported Versions

| Version | Supported |
|---|---|
| `main` branch (latest) | Yes |
| Older commits / forks | No — please update to `main` |

## Secret Handling

- Secrets never belong in this repository. `.gitignore` blocks `.env`
  files, PEM keys, and credential stores, and `.gitleaks.toml` scans
  for bearer tokens, private keys, and hardcoded secret assignments
  before push.
- If you find a secret in history, treat it as compromised: report it
  privately using the steps above.
