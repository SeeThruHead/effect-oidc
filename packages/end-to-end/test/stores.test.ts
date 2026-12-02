import { Grants } from "@effect-oidc/provider/grant/Grants"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import type { Records } from "@effect-oidc/provider/storage/Records"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { account, callback, layer as providerLayer, scopes } from "../support/Provider.ts"
import { stores } from "../support/Stores.ts"

const client = ClientId.make("web")

const races = (name: string, store: Layer.Layer<Records>) =>
  layer(providerLayer({ records: store }), { timeout: "60 seconds" })(`grants in ${name}`, (it) => {
    const opened = Effect.gen(function* () {
      const grants = yield* Grants

      return yield* grants.open({
        client,
        signIn: { account: account.id, at: yield* DateTime.now },
        scopes,
        binding: { redirectUri: RedirectUri.make(callback) },
      })
    })

    it.effect("redeem one code once, however many ask", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* opened
        const code = yield* grants.issueCode(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () =>
            Effect.exit(
              grants.redeem({ code, client, redirectUri: callback, verifier: Option.none() }),
            ),
          { concurrency: "unbounded" },
        )
        const token = yield* grants.issueAccessToken(grant, scopes)
        const refused = yield* Effect.flip(grants.access(token))

        assert.strictEqual(exits.filter((exit) => exit._tag === "Success").length, 1)
        assert.include(refused, { reason: "Revoked" })
      }),
    )

    it.effect("rotate one refresh token once, however many ask", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* opened
        const token = yield* grants.issueRefreshToken(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () => Effect.exit(grants.rotate({ token, client })),
          { concurrency: "unbounded" },
        )

        assert.strictEqual(exits.filter((exit) => exit._tag === "Success").length, 1)
      }),
    )
  })

describe.each(Object.entries(stores))("%s", (name, store) => {
  races(name, store)
})
