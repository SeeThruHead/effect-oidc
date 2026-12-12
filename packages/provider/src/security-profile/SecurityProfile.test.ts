import { Authentication } from "../client/Client.ts"
import { assert, describe, it } from "@effect/vitest"
import { Duration, Effect, Layer, Option, type Schema } from "effect"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { ClientId } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { callback, clientWith, publicClient, type ClientFields } from "../testing/Samples.ts"
import * as SecurityProfile from "./SecurityProfile.ts"

const proving = (method: string): ClientFields["authentication"] =>
  Authentication.cases.Confidential.make({ method, secrets: [] })

const held = (metadata: Schema.JsonObject, changes: Partial<ClientFields> = {}) =>
  SecurityProfile.withProfile(
    clientWith({ authentication: proving("private_key_jwt"), metadata, ...changes }),
  )

const fapi2 = { security_profile: "fapi2" }

const signing = { security_profile: "fapi2-message-signing" }

describe("an app under the profile", () => {
  it("is held to it, whatever else it registered", () => {
    const found = held(
      { ...fapi2, kept: 1, refresh_token_rotation: true },
      {
        pkce: "Optional",
        redirectUris: [callback, RedirectUri.make("http://127.0.0.1/cb")],
        responseTypes: ["code", "id_token"],
        grantTypes: ["authorization_code", "implicit"],
        idTokenAlgorithm: "RS256",
      },
    )

    assert.deepStrictEqual(
      found,
      Option.some(
        clientWith({
          authentication: proving("private_key_jwt"),
          pkce: "Required",
          redirectUris: [callback],
          responseTypes: ["code"],
          grantTypes: ["authorization_code"],
          idTokenAlgorithm: "PS256",
          metadata: {
            ...fapi2,
            kept: 1,
            dpop_bound_access_tokens: true,
            authorization_signed_response_alg: "PS256",
            require_pushed_authorization_requests: true,
            refresh_token_rotation: false,
          },
        }),
      ),
    )
  })

  it("keeps the algorithms the profile allows", () => {
    const found = held(
      { ...fapi2, authorization_signed_response_alg: "EdDSA" },
      { idTokenAlgorithm: "ES256" },
    )

    assert.deepStrictEqual(
      Option.map(found, ({ idTokenAlgorithm, metadata }) => [
        idTokenAlgorithm,
        metadata["authorization_signed_response_alg"],
      ]),
      Option.some(["ES256", "EdDSA"]),
    )
  })

  it("has its tokens bound by its certificate when it says so, or else by a key", () => {
    const certificate = held({ ...fapi2, tls_client_certificate_bound_access_tokens: true })
    const metadata = Option.getOrThrow(certificate).metadata

    assert.notProperty(metadata, "dpop_bound_access_tokens")
  })

  it("must sign its requests when the profile is the one that signs", () => {
    const signs = Option.getOrThrow(held(signing)).metadata
    const plain = Option.getOrThrow(held(fapi2)).metadata

    assert.deepInclude(signs, { require_signed_request_object: true })
    assert.notProperty(plain, "require_signed_request_object")
  })

  it.each([
    ["private_key_jwt", true],
    ["tls_client_auth", true],
    ["self_signed_tls_client_auth", true],
    ["client_secret_basic", false],
    ["client_secret_post", false],
  ])("that proves itself by %s is known: %s", (method, expected) => {
    const found = held(fapi2, { authentication: proving(method) })

    assert.strictEqual(Option.isSome(found), expected)
  })

  it("that proves nothing is not known", () => {
    const found = SecurityProfile.withProfile(publicClient({ metadata: fapi2 }))

    assert.deepStrictEqual(found, Option.none())
  })
})

describe("an app under no profile", () => {
  it("is as it was", () => {
    const plain = clientWith()
    const odd = clientWith({ metadata: { security_profile: "odd" } })

    assert.deepStrictEqual(SecurityProfile.withProfile(plain), Option.some(plain))
    assert.deepStrictEqual(SecurityProfile.withProfile(odd), Option.some(odd))
  })
})

describe("a registry with the profile over it", () => {
  const weak = clientWith({ id: ClientId.make("weak"), metadata: fapi2 })

  it.effect("knows each app as the profile has it", () =>
    Effect.gen(function* () {
      const registry = yield* ClientRegistry

      assert.deepStrictEqual(yield* registry.find(ClientId.make("web")), Option.some(clientWith()))
      assert.deepStrictEqual(yield* registry.find(weak.id), Option.none())
      assert.deepStrictEqual(yield* registry.find(ClientId.make("none")), Option.none())
    }).pipe(
      Effect.provide(
        SecurityProfile.layer.pipe(Layer.provide(ClientRegistry.layerStatic([clientWith(), weak]))),
      ),
    ),
  )
})

describe("what the profile asks of others", () => {
  it("is three algorithms, and requests of an hour", () => {
    assert.deepStrictEqual(SecurityProfile.algorithms, ["PS256", "ES256", "EdDSA"])
    assert.strictEqual(Duration.toMinutes(SecurityProfile.longestRequest), 60)
  })
})
