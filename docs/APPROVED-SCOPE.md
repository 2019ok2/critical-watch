# Approved scope

Collect CVSS >= 9.0 OR explicitly Critical candidates every 12 hours on Windows, then classify applicability later. Keep all NVD products; supplement with Red Hat, Amazon Linux 2023 and Oracle MySQL official CSAF. Never infer RDS applicability from upstream MySQL.

Persist a merged CVE review queue, source evidence, human status (未確認 / 確認中 / 確認済み), and notes across runs. Re-review substantive score, affected-product or remediation changes. Timestamp-only changes remain in history without reopening reviewed work. Unknown changes remain visible. Preserve no-CVE advisories using a source/advisory key.

Provide Windows connectivity/task preflight and clear sign-in versus unattended scheduling options. Do not register on the user's machine, notify Teams, deploy servers, or inspect assets. Actual Windows operation cannot be verified in this Linux workspace.

## v2.2 addition (user request, 2026-12-03)

Teams notification is now in scope: post new, reappeared or substantively changed candidates that still meet the threshold and relate to watched products (RHEL, Amazon Linux, MySQL by default; config/notify.json), plus source failure/recovery, via a Teams Workflows webhook stored with Windows DPAPI. Collection, review and checkpoint semantics are unchanged; notification never infers RDS applicability.
