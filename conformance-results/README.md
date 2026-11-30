# Conformance results

Results of the OpenID Foundation conformance suite against `apps/conformance`, written by `bun run suite <plan>` there
and collected by `bun run suite:summary`.

`REVIEW` means the automated part passed and the suite wants a person to look at a screenshot of the page shown. The
formal certification asks for those screenshots. `SKIPPED` means the feature is optional and not offered.

The FAPI-CIBA plans run with Caddy in front, which asks for client certificates and passes them on. It also answers with
`x-fapi-interaction-id`, which FAPI 1 asks of a resource server; `/userinfo` stands in for one there.

| Plan | Suite | Passed | Warning | Review | Skipped | Failed |
| --- | --- | --- | --- | --- | --- | --- |
| basic | release-v5.3.5 | 30 | 0 | 4 | 1 | 0 |
| config | release-v5.3.5 | 1 | 0 | 0 | 0 | 0 |
| dynamic | release-v5.3.5 | 14 | 0 | 6 | 3 | 0 |
| implicit | release-v5.3.5 | 46 | 0 | 6 | 6 | 0 |
| hybrid | release-v5.3.5 | 84 | 0 | 9 | 9 | 0 |
| rp-initiated-logout | release-v5.3.5 | 3 | 0 | 8 | 0 | 0 |
| backchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
| frontchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
| session-management | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 |
| fapi2-security-profile | release-v5.3.5 | 51 | 1 | 0 | 1 | 0 |
| fapi2-message-signing | release-v5.3.5 | 65 | 1 | 0 | 1 | 0 |
| fapi-ciba-poll | release-v5.3.5 | 34 | 0 | 0 | 1 | 0 |
| fapi-ciba-ping | release-v5.3.5 | 39 | 0 | 0 | 1 | 0 |
