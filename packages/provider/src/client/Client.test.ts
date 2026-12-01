import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import { Client } from "./Client.ts"

const accepts = (schema: Schema.ConstraintDecoder<unknown>, value: unknown): boolean =>
  Exit.isSuccess(Schema.decodeUnknownExit(schema)(value))

describe("a client", () => {
  it("only a confidential web client may waive PKCE", () => {
    const client = {
      id: "x",
      name: "X",
      redirectUris: [],
      grantTypes: [],
      responseTypes: [],
      scopes: [],
      consent: "Required",
      idTokenAlgorithm: "RS256",
      metadata: {},
    }
    const confidential = { _tag: "Confidential", method: "client_secret_basic", secrets: [] }
    const allowed = (application: string, authentication: object, pkce: string) =>
      accepts(Client, { ...client, application, authentication, pkce })

    assert.isTrue(allowed("Web", confidential, "Optional"))
    assert.isTrue(allowed("Native", { _tag: "Public" }, "Required"))
    assert.isFalse(allowed("Web", { _tag: "Public" }, "Optional"))
    assert.isFalse(allowed("Native", confidential, "Optional"))
  })
})
