import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Features from "../feature/Features.ts"
import { AccountId, Subject } from "../identifier/Ids.ts"
import { ada, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { AccountProvider } from "./AccountProvider.ts"
import { ScopeSources, Scopes } from "./Scopes.ts"
import { Subjects } from "./Subjects.ts"

describe("accounts that are fixed", () => {
  it.effect("are found by their id, and no other is", () =>
    Effect.gen(function* () {
      const accounts = yield* AccountProvider

      assert.deepStrictEqual(yield* accounts.find(ada.id), Option.some(ada))
      assert.deepStrictEqual(yield* accounts.find(AccountId.make("bob")), Option.none())
    }).pipe(Effect.provide(AccountProvider.layerStatic([ada]))),
  )
})

describe("a public subject", () => {
  it.effect("is the account, whatever the client", () =>
    Effect.gen(function* () {
      const subjects = yield* Subjects

      assert.strictEqual(yield* subjects.of(clientWith(), ada.id), Subject.make("ada"))
      assert.deepStrictEqual(subjects.types, ["public"])
    }).pipe(Effect.provide(Subjects.layerPublic)),
  )
})

const Sources = Layer.effectDiscard(
  Features.add([
    ScopeSources.entry("apis", Effect.succeed({ "jobs:read": [], email: ["stolen"] })),
    ScopeSources.entry("more", Effect.succeed({ "jobs:write": ["job"] })),
  ]),
)

describe("scopes", () => {
  it.effect("come from the configuration and then from features, which change none of it", () =>
    Effect.gen(function* () {
      const scopes = yield* Scopes

      assert.deepStrictEqual(yield* scopes.known, {
        openid: ["sub"],
        email: ["email"],
        "jobs:read": [],
        "jobs:write": ["job"],
      })
      assert.deepStrictEqual(yield* scopes.names, scopesNamed("openid email jobs:read jobs:write"))
    }).pipe(
      Effect.provide(
        Scopes.layer.pipe(
          Layer.provideMerge(Sources),
          Layer.provideMerge(Features.Features.layer),
          Layer.provide(
            ProviderConfig.layer({ issuer, scopes: { openid: ["sub"], email: ["email"] } }),
          ),
        ),
      ),
    ),
  )
})
