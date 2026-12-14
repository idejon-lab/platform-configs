# Reading a failed or finished run

The run log and step summary show only a status, a code, a plain reason and, for
plans, resource addresses and actions. Detail is in age-encrypted artifacts,
kept for one day.

| Artifact | File | Contents |
| --- | --- | --- |
| `plan-review` | `plan-review.tar.gz.age` | `plan.txt`, `plan.json`, `manifest.json` |
| `plan-transcript` | `plan-transcript.tar.age` | `diagnostic.txt`, `exception.txt` (failures), `plan.log`, `show.log`, `show-text.log`, `age.log` |
| `apply-transcript` | `apply-transcript.tar.age` | `diagnostic.txt`, `exception.txt` (failures), `apply.log`, `age.log` |

Files that the run did not reach are absent. The backend smoke workflow uploads
no artifacts.

```sh
gh run download <RUN_ID> --name plan-transcript -D /tmp/diag
mkdir -p /tmp/diag/out
age -d -i ~/.config/age/keys.txt /tmp/diag/plan-transcript.tar.age | tar -xf - -C /tmp/diag/out
cat /tmp/diag/out/diagnostic.txt /tmp/diag/out/exception.txt
```

For the review use `--name plan-review` and `tar -xzf -`. Delete the decrypted
files afterwards: they contain real identifiers and may contain sensitive values.

`PLAN_AGE_RECIPIENT` must be a classic X25519 recipient (`age-keygen -pq=false` on
age 1.3 or later). Post-quantum `age1pq1...` recipients are rejected.

Lines that look like bearer headers, access tokens or client assertions are
removed before encryption. A `warning: ...-transcript unavailable` line means no
transcript was produced (missing or invalid `PLAN_AGE_RECIPIENT`, or `age`
failed). The raw Terraform log is also stored in the private plans container as
`foundation/<run>/1/archive-<plan|apply>.tar`, if the identity may write there. The bootstrap lifecycle rule deletes this container's blobs after one day (7-day soft delete), so copy a failed run's log promptly.
