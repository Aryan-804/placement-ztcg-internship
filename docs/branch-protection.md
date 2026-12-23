# Branch Protection Recommendations

Recommended settings for the `main` branch of this repository
(GitHub → Settings → Branches → Add branch protection rule → `main`).
The goal: nothing reaches `main` without review and a clean secret scan.

## Recommended rule: `main`

| Setting | Value | Why |
|---|---|---|
| Require a pull request before merging | On | Every change is reviewed; no direct pushes to `main` |
| Required approvals | 1 | A second pair of eyes catches mistakes and secrets |
| Dismiss stale pull request approvals when new commits are pushed | On | Approval must match the exact code being merged |
| Require review from Code Owners | On (when CODEOWNERS exists) | Security files (`.gitleaks.toml`, `SECURITY.md`) get owner review |
| Require status checks to pass before merging | On | CI must be green before merge |
| Required status checks | `gitleaks` (secret scan) | Blocks merges that introduce secrets |
| Require branches to be up to date before merging | On | Tests run against the real merge result |
| Require conversation resolution before merging | On | Review comments cannot be ignored |
| Require signed commits | Recommended | Proves commit authorship (GPG/SSH signing) |
| Require linear history | Optional | Cleaner, auditable history |
| Do not allow bypassing the above settings | On | Rules apply to admins too |
| Allow force pushes | **Off** | History cannot be rewritten to hide a leaked secret |
| Allow deletions | **Off** | `main` cannot be deleted accidentally or maliciously |

## Suggested CODEOWNERS

Create `.github/CODEOWNERS` so security-sensitive files always need
maintainer review:

```
# Security configuration requires maintainer review
/.gitleaks.toml   @Aryan-804
/.gitignore       @Aryan-804
/SECURITY.md      @Aryan-804
```

## Suggested CI check (gitleaks)

Add `.github/workflows/gitleaks.yml` so the scan runs on every PR:

```yaml
name: gitleaks
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

Then mark the `gitleaks` check as required in the branch rule above.

## If a secret is ever committed

1. **Revoke/rotate the credential immediately** — assume it is public.
2. Remove it from history (`git filter-repo`) and force-push only with
   maintainer approval, understanding this is the one exception to the
   no-force-push rule.
3. Report it privately per `SECURITY.md`.
