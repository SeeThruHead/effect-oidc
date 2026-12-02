# Conformance results

What the OpenID Foundation's conformance suite made of `apps/conformance`, a deployment made for it. This is not a
certification, which is a submission to the Foundation that has not been made. CI runs every plan here, from the list in
`apps/conformance/suite/plans.json`, and a test fails if a plan is listed in one place and not in the other. Each row
says the commit it is of, when it ran and, where CI ran it, the run.

- **Passed**: the suite checked the whole test by itself and found nothing wrong.
- **Warning**: the suite finished the test and found something that it advises against or does not know, but does not
  call a failure. CI does not stop for it.
- **Review**: the part that the suite can check was right, and then the test shows a page that a person has to judge.
  The suite cannot say whether the page is right, so this is not a pass yet. The pages in `review` were photographed by
  hand at an earlier commit, and nobody outside the project has judged them.
- **Skipped**: the suite did not run the test, because it is about something this deployment does not offer. It says
  nothing for or against.
- **Failed**: anything else. CI stops for it.

The FAPI-CIBA plans run with Caddy in front, which asks for client certificates and passes them on. It also answers with
`x-fapi-interaction-id`, which FAPI 1 asks of a resource server; `/userinfo` stands in for one there.

| Plan | Suite | Passed | Warning | Review | Skipped | Failed | Commit | Date | Run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| basic | release-v5.3.5 | 30 | 0 | 4 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| basic-themed | release-v5.3.5 | 30 | 0 | 4 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| implicit | release-v5.3.5 | 46 | 0 | 6 | 6 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| hybrid | release-v5.3.5 | 84 | 0 | 9 | 9 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| config | release-v5.3.5 | 1 | 0 | 0 | 0 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| dynamic | release-v5.3.5 | 14 | 0 | 6 | 3 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| rp-initiated-logout | release-v5.3.5 | 3 | 0 | 8 | 0 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| session-management | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| frontchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| backchannel-rp-initiated-logout | release-v5.3.5 | 2 | 0 | 0 | 0 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| fapi2-security-profile | release-v5.3.5 | 51 | 1 | 0 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| fapi2-message-signing | release-v5.3.5 | 65 | 1 | 0 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| fapi-ciba-poll | release-v5.3.5 | 34 | 0 | 0 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |
| fapi-ciba-ping | release-v5.3.5 | 39 | 0 | 0 | 1 | 0 | [fada92a](https://github.com/SeeThruHead/effect-oidc/commit/fada92ae7d44771a62e87cec95473757eb586a96) | 2026-12-02 | [run](https://github.com/SeeThruHead/effect-oidc/actions/runs/46790947922) |

## Every test that is not a plain pass

| Plan | Result | Test | What the suite said |
| --- | --- | --- | --- |
| basic | review | oidcc-prompt-login |  |
| basic | review | oidcc-max-age-1 |  |
| basic | review | oidcc-ensure-registered-redirect-uri |  |
| basic | skipped | oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported |  |
| basic | review | oidcc-ensure-request-object-with-redirect-uri |  |
| basic-themed | review | oidcc-prompt-login |  |
| basic-themed | review | oidcc-max-age-1 |  |
| basic-themed | review | oidcc-ensure-registered-redirect-uri |  |
| basic-themed | skipped | oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported |  |
| basic-themed | review | oidcc-ensure-request-object-with-redirect-uri |  |
| implicit | review | oidcc-prompt-login |  |
| implicit | review | oidcc-max-age-1 |  |
| implicit | review | oidcc-ensure-registered-redirect-uri |  |
| implicit | skipped | oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported |  |
| implicit | skipped | oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported |  |
| implicit | skipped | oidcc-ensure-request-object-with-redirect-uri |  |
| hybrid | review | oidcc-prompt-login |  |
| hybrid | review | oidcc-max-age-1 |  |
| hybrid | review | oidcc-ensure-registered-redirect-uri |  |
| hybrid | skipped | oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported |  |
| hybrid | skipped | oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported |  |
| hybrid | skipped | oidcc-ensure-request-object-with-redirect-uri |  |
| dynamic | skipped | oidcc-idtoken-unsigned |  |
| dynamic | review | oidcc-ensure-redirect-uri-in-authorization-request |  |
| dynamic | review | oidcc-redirect-uri-query-mismatch |  |
| dynamic | review | oidcc-redirect-uri-query-added |  |
| dynamic | review | oidcc-registration-logo-uri |  |
| dynamic | review | oidcc-registration-policy-uri |  |
| dynamic | review | oidcc-registration-tos-uri |  |
| dynamic | skipped | oidcc-request-uri-unsigned |  |
| dynamic | skipped | oidcc-ensure-request-object-with-redirect-uri |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-bad-post-logout-redirect-uri |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-modified-id-token-hint |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-no-id-token-hint |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-no-params |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-no-post-logout-redirect-uri |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-only-state |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri |  |
| rp-initiated-logout | review | oidcc-rp-initiated-logout-bad-id-token-hint |  |
| fapi2-security-profile | warning | fapi2-security-profile-final-test-claims-parameter-identity-claims | id_token includes claims with names that are not known. This may indicate the authorization server has misunderstood the spec, or it may be using extensions the test suite is unaware of. |
| fapi2-security-profile | skipped | fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint |  |
| fapi2-message-signing | warning | fapi2-security-profile-final-test-claims-parameter-identity-claims | id_token includes claims with names that are not known. This may indicate the authorization server has misunderstood the spec, or it may be using extensions the test suite is unaware of. |
| fapi2-message-signing | skipped | fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint |  |
| fapi-ciba-poll | skipped | fapi-ciba-id1-ensure-mtls-holder-of-key-required-at-non-alias-token-endpoint |  |
| fapi-ciba-ping | skipped | fapi-ciba-id1-ensure-mtls-holder-of-key-required-at-non-alias-token-endpoint |  |
