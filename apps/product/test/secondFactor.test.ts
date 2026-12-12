import * as Features from "@effect-oidc/provider/feature/Features"
import { AuthorizationDemands } from "@effect-oidc/provider/authorization/Authorization"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect } from "effect"
import { ClientAccess, Clients, type ClientSettings } from "../src/clients/Clients.ts"
import * as Product from "./Product.ts"

const callback = RedirectUri.make("https://app.example/cb")

const settings: ClientSettings = {
  name: "App",
  redirectUris: [callback],
  postLogoutRedirectUris: [],
  isPublic: false,
  pkce: "Required",
  consent: "Implicit",
  access: ClientAccess.cases.Everyone.make({}),
}

const isGoodEnough = Effect.fnUntraced(function* (
  changes: Partial<ClientSettings>,
  amr: ReadonlyArray<string> | undefined,
) {
  const clients = yield* Clients
  const demands = yield* Features.view(AuthorizationDemands)
  const sessions = yield* Sessions
  const { user } = yield* Product.person(`with-${(amr ?? ["nothing"]).join("-")}`)
  const { view } = yield* clients.create({ ...settings, ...changes })
  const client = yield* clients.find(view.id)
  const at = yield* DateTime.now
  const { session } = yield* sessions.start({
    account: user.id,
    at,
    ...(amr === undefined ? {} : { amr }),
  })
  const all = yield* demands.all
  const request = {
    client: client.id,
    responseType: "code",
    target: { client: client.id, redirectUri: callback, mode: "query" },
    scopes: [],
    prompts: [],
  }

  return all.every((demand) => demand({ client, request, session }))
})

layer(Product.layer)("an app that requires a second factor", (it) => {
  it.effect.each([
    [["hwk", "user"], true],
    [["pwd", "otp", "mfa"], true],
    [["pwd"], false],
    [["otp"], false],
    [undefined, false],
  ] as const)(
    "after signing in with %o: %s",
    Effect.fnUntraced(function* ([amr, isEnough]) {
      assert.strictEqual(yield* isGoodEnough({ secondFactor: true }, amr), isEnough)
    }),
  )

  it.effect("is the only kind that does", () =>
    Effect.gen(function* () {
      assert.isTrue(yield* isGoodEnough({}, ["pwd", "kba"]))
    }),
  )

  it.effect("and other settings of an app reach the provider", () =>
    Effect.gen(function* () {
      const clients = yield* Clients
      const { view } = yield* clients.create({ ...settings, accessMinutes: 5, refreshDays: 2 })
      const client = yield* clients.find(view.id)

      assert.deepInclude(client.metadata, {
        access_token_lifetime: 300,
        refresh_token_lifetime: 172_800,
      })
    }),
  )
})
