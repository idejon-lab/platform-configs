# Pipeline Diagnostic Decrypt Guide

## Quick Reference

```bash
# 1. Download encrypted artifact from GitHub run
gh run download <RUN_ID> --name plan-transcript.tar.age -D /tmp/diag
gh run download <RUN_ID> --name approve-transcript.tar.age -D /tmp/diag
gh run download <RUN_ID> --name apply-transcript.tar.age -D /tmp/diag

# 2. Decrypt with age
age -d -i ~/.config/age/keys.txt -o /tmp/diag.tar /tmp/diag/plan-transcript.tar.age

# 3. Inspect
tar -tf /tmp/diag.tar
tar -xvf /tmp/diag.tar -C /tmp/diag_extracted
cat /tmp/diag_extracted/diagnostic.txt
cat /tmp/diag_extracted/plan.log        # or approve.log / apply.log
```

## What Each Artifact Contains

| Artifact | Phase | Contents |
|----------|-------|----------|
| `plan-transcript.tar.age` | Plan (success or failure) | `diagnostic.txt` (phase, intent, rejection_code, http_status, plan_sha256, source_commit) + `plan.log` (sanitized) |
| `approve-transcript.tar.age` | Approval (success or failure) | `diagnostic.txt` (phase, intent, rejection_code, http_status, stage) + `approve.log` (sanitized) |
| `apply-transcript.tar.age` | Apply (success or failure) | `diagnostic.txt` (phase, intent, rejection_code, http_status, stage) + `apply.log` (sanitized) |
| `prove-transcript.tar.age` | Prove/Smoke (success or failure) | `diagnostic.txt` (phase, intent, result) |
| `plan-review.tar.gz.age` | Plan review (encrypted plan text) | Terraform plan text, age-encrypted (separate from diagnostics) |

## Sanitization

Encrypted logs are sanitized before inclusion — lines matching these patterns are replaced with `*** [sensitive value removed] ***`:
- `Bearer <token>` headers
- `"access_token": "<value>"` JSON bodies
- `client_assertion=<value>` form data
- `ACTIONS_ID_TOKEN_REQUEST_TOKEN` values

**Never included in diagnostics:** raw auth tokens, bearer headers, client_assertion bodies, private keys, state files, or bootstrap receipt JSON.

## Operational Context Fields

When available, the diagnostic header includes:

| Field | When Present | Example |
|-------|-------------|---------|
| `rejection_code` | On any failure | `invalid-receipt-run`, `intent-mismatch` |
| `http_status` | On HTTP errors (from RemoteHTTPFailure) | `404`, `503` |
| `stage` | Which phase failed | `plan`, `approve-validation` |
| `plan_sha256` | When manifest is available (plan/apply) | `a1b2c3...` |
| `source_commit` | When manifest is available | `deadbeef...` |

## Retention & Limitations

### GitHub Artifacts
- **Retention:** GitHub-hosted runner artifacts expire after 90 days (free tier) or configurable (Actions settings).
- **Access:** Requires `repo` scope or explicit share link. Public repos: artifacts accessible to anyone with run URL until expiry.
- **Run outage:** If the runner crashes mid-artifact-upload, the artifact may be incomplete or missing. The _diagnostic_on_failure() hook runs in the exception handler before the step fails, so it has the highest chance of completion.

### Age Encryption
- **Recipient required:** The `PLAN_AGE_RECIPIENT` env var must be set to a valid age public key (`age1[a-z0-9]{58}`). If missing or invalid, a warning is printed and the encrypted file is NOT uploaded (but the primary outcome is unaffected).
- **Key management:** Private keys must be kept secure. Lost keys = unrecoverable diagnostics.
- **age binary:** The `age` binary must be installed on the runner. If absent, the upload silently skips (warning printed).

### Runner Environment
- If the runner is completely unavailable (pre-flight failure), no diagnostic is created — there's no process to run the exception handler.
- If the runner runs out of disk space during archive creation, the diagnostic upload silently fails.
- The diagnostics are uploaded **best-effort** — they never mask or affect the primary pipeline outcome (planned, approved, applied, rejected).

### Approval Path HTTP Failures
When `validate_plan_job()` fails (GitHub API unreachable, rate-limited), the encrypted diagnostic captures the HTTP status code and safe error code. This is critical for diagnosing runner-outage scenarios where the API may return 503 or 429.

## Verification Checklist

After downloading and decrypting, verify:
- [ ] `diagnostic.txt` is valid UTF-8 with expected fields
- [ ] `rejection_code` identifies the failure reason
- [ ] `http_status` (if present) matches the expected error
- [ ] Log content is sanitized (no tokens, bearer headers, or access_token bodies)
- [ ] `plan_sha256`/`source_commit` match the run metadata (if manifest was available)
