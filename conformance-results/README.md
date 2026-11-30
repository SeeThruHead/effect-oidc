# Conformance results

Results of the OpenID Foundation conformance suite against `apps/conformance`, written by `bun run suite <plan>` there
and collected by `bun run suite:summary`.

`REVIEW` means the automated part passed and the suite wants a person to look at a screenshot of the page shown. The
formal certification asks for those screenshots. `SKIPPED` means the feature is optional and not offered.

| Plan | Suite | Passed | Warning | Review | Skipped | Failed |
| --- | --- | --- | --- | --- | --- | --- |
| basic | release-v5.3.5 | 30 | 0 | 4 | 1 | 0 |
| config | release-v5.3.5 | 1 | 0 | 0 | 0 | 0 |
| rp-initiated-logout | release-v5.3.5 | 3 | 0 | 8 | 0 | 0 |
| backchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
| frontchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
| session-management | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
