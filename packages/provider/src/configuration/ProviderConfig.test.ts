import { assert, describe, it } from "@effect/vitest"
import { Duration, Effect } from "effect"
import { issuer, scopesNamed } from "../testing/Samples.ts"
import { ProviderConfig, defaultLifetimes, standardScopes } from "./ProviderConfig.ts"

const configured = (options: Parameters<typeof ProviderConfig.layer>[0]) =>
  ProviderConfig.pipe(Effect.provide(ProviderConfig.layer(options)))

describe("the configuration", () => {
  it.effect("needs no more than an issuer", () =>
    Effect.gen(function* () {
      const config = yield* configured({ issuer })

      assert.deepStrictEqual(config, {
        issuer,
        scopes: standardScopes,
        scopeNames: scopesNamed("openid profile email address phone offline_access"),
        lifetimes: defaultLifetimes,
        acrValues: [],
        sharedSession: true,
      })
    }),
  )

  it.effect("is what it was given where it was given something", () =>
    Effect.gen(function* () {
      const config = yield* configured({
        issuer,
        scopes: { jobs: [] },
        lifetimes: { code: Duration.seconds(5) },
        acrValues: ["1"],
        sharedSession: false,
      })

      assert.deepStrictEqual(config, {
        issuer,
        scopes: { jobs: [] },
        scopeNames: scopesNamed("jobs"),
        lifetimes: { ...defaultLifetimes, code: Duration.seconds(5) },
        acrValues: ["1"],
        sharedSession: false,
      })
    }),
  )

  it("keeps a code for a minute, and the rest as long as it says", () => {
    const seconds = Object.values(defaultLifetimes).map(Duration.toSeconds)

    assert.deepStrictEqual(seconds, [60, 3600, 3600, 1_209_600, 1_209_600, 3600, 31_536_000])
  })
})

describe("the standard scopes", () => {
  it("give the claims OpenID Connect says", () => {
    assert.deepStrictEqual(standardScopes, {
      openid: ["sub"],
      profile: [
        "name",
        "family_name",
        "given_name",
        "middle_name",
        "nickname",
        "preferred_username",
        "profile",
        "picture",
        "website",
        "gender",
        "birthdate",
        "zoneinfo",
        "locale",
        "updated_at",
      ],
      email: ["email", "email_verified"],
      address: ["address"],
      phone: ["phone_number", "phone_number_verified"],
      offline_access: [],
    })
  })
})
