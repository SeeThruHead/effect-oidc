import { assert, describe, it } from "@effect/vitest"
import { clientWith } from "../testing/Samples.ts"
import { hasSteps, isBoundAsAsked } from "./ClientDemands.ts"

describe("a client that demands steps", () => {
  it.each([
    ["require_pushed_authorization_requests", "pushed"],
    ["require_signed_request_object", "request_object"],
  ])("by %s needs %s", (demand, step) => {
    const demanding = clientWith({ metadata: { [demand]: true } })

    assert.isFalse(hasSteps(demanding, []))
    assert.isFalse(hasSteps(demanding, ["another"]))
    assert.isTrue(hasSteps(demanding, ["another", step]))
    assert.isTrue(hasSteps(clientWith({ metadata: { [demand]: false } }), []))
    assert.isTrue(hasSteps(clientWith({ metadata: { [demand]: "true" } }), []))
  })

  it("needs every one it demands", () => {
    const metadata = {
      require_pushed_authorization_requests: true,
      require_signed_request_object: true,
    }

    assert.isFalse(hasSteps(clientWith({ metadata }), ["pushed"]))
    assert.isTrue(hasSteps(clientWith({ metadata }), ["pushed", "request_object"]))
  })
})

describe("a client that demands bound tokens", () => {
  it.each([
    ["dpop_bound_access_tokens", "jkt"],
    ["tls_client_certificate_bound_access_tokens", "x5t#S256"],
  ])("by %s needs one bound by %s", (demand, confirmation) => {
    const demanding = clientWith({ metadata: { [demand]: true } })

    assert.isFalse(isBoundAsAsked(demanding, {}))
    assert.isFalse(isBoundAsAsked(demanding, { other: "x" }))
    assert.isTrue(isBoundAsAsked(demanding, { [confirmation]: "x" }))
    assert.isTrue(isBoundAsAsked(clientWith(), {}))
  })
})
