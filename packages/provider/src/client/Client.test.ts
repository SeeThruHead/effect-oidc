import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import { RedirectUri } from "../identifier/Uris.ts"
import { callback, clientWith, publicClient } from "../testing/Samples.ts"
import { Client, acceptsRedirect, allowsGrant } from "./Client.ts"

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

describe("a client's grants", () => {
  it("are the ones it was registered with", () => {
    const client = clientWith({ grantTypes: ["refresh_token"] })

    assert.isTrue(allowsGrant(client, "refresh_token"))
    assert.isFalse(allowsGrant(client, "refresh"))
  })
})

describe("a client's redirects", () => {
  const local = RedirectUri.make("http://127.0.0.1/cb")

  const requested = RedirectUri.make("http://127.0.0.1:8080/cb")

  it("are the ones it was registered with", () => {
    assert.isTrue(acceptsRedirect(clientWith(), callback))
    assert.isFalse(acceptsRedirect(clientWith(), RedirectUri.make(`${callback}/more`)))
    assert.isFalse(acceptsRedirect(clientWith({ redirectUris: [] }), callback))
  })

  it("may be on any local port when it is a native app", () => {
    assert.isTrue(acceptsRedirect(publicClient({ redirectUris: [callback, local] }), requested))
    assert.isFalse(acceptsRedirect(clientWith({ redirectUris: [local] }), requested))
  })
})
