import { BunServices } from "@effect/platform-bun"
import { ClientAccess } from "../src/clients/Clients.ts"
import { assert, layer } from "@effect/vitest"
import { Array, Duration, Effect, Schedule, Schema } from "effect"
import type { Page } from "playwright"
import { CHALLENGE, VERIFIER, signInWithPassword, visit } from "./Pages.ts"
import { CHANGE, asAdmin, newPage, profile, setPassword, withPassword } from "./People.ts"
import * as RealApp from "./RealApp.ts"
import { Running, act, callback, origin } from "./Running.ts"

const authorize = `${origin}/authorize?${new URLSearchParams({
  client_id: "app",
  response_type: "code",
  scope: "openid offline_access",
  prompt: "login",
  redirect_uri: callback,
  code_challenge: CHALLENGE,
  code_challenge_method: "S256",
}).toString()}`

const NewClient = Schema.Struct({
  client: Schema.Struct({ id: Schema.String }),
  secret: Schema.Struct({ value: Schema.String }),
})

const isSignedIn = Effect.fnUntraced(function* (page: Page) {
  yield* visit(page, "/account")

  return new URL(page.url()).pathname === "/account"
})

const redeemed = Effect.fnUntraced(function* (page: Page) {
  const code = new URL(page.url()).searchParams.get("code")
  if (code === null) return false
  const reply = yield* act(() =>
    fetch(`${origin}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: "app",
        code,
        redirect_uri: callback,
        code_verifier: VERIFIER,
      }),
    }),
  )

  return reply.ok
})

const tried = Effect.fnUntraced(function* (page: Page, password: string) {
  yield* signInWithPassword(page, "racer", password)
  yield* act(() => page.waitForLoadState("networkidle"))
})

const passwordOf = (round: number): string => `the password of round ${round}`

const atApp = Effect.fnUntraced(function* (page: Page) {
  const cookies = yield* act(() => page.context().cookies(RealApp.address))
  const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join("; ")
  const reply = yield* act(() =>
    fetch(`${RealApp.address}/index.html`, { headers: { cookie }, redirect: "manual" }),
  )

  return reply.status
})

const isOutOfApp = (page: Page) =>
  atApp(page).pipe(
    Effect.repeat({ until: (status) => status === 302, schedule: Schedule.spaced("200 millis") }),
    Effect.timeout("20 seconds"),
  )

const useApp = Effect.fnUntraced(function* (page: Page, username: string, password: string) {
  const own = `${RealApp.address}/index.html?${new URLSearchParams({ visit: password }).toString()}`
  yield* act(() => page.goto(own))
  yield* signInWithPassword(page, username, password)
  yield* act(() => page.waitForURL(own))

  return yield* act(() => page.innerText("body"))
})

layer(Running.layer, { timeout: "120 seconds", excludeTestServices: true })(
  "ending access, in a browser",
  (it) => {
    it.effect(
      "a sign-in with the old password does not survive a change that overlaps with it",
      () =>
        Effect.gen(function* () {
          const { page: home } = yield* withPassword("racer", passwordOf(0))

          const round = Effect.fnUntraced(function* (number: number) {
            const away = yield* newPage
            yield* act(() => away.goto(authorize))
            yield* visit(home, "/account")
            yield* Effect.all(
              [
                Effect.delay(
                  setPassword(home, passwordOf(number + 1), CHANGE),
                  Duration.millis(number * 25),
                ),
                tried(away, passwordOf(number)),
              ],
              { concurrency: "unbounded" },
            )
            const hasTokens = yield* redeemed(away)

            return { away: yield* isSignedIn(away), home: yield* isSignedIn(home), hasTokens }
          })

          const rounds = yield* Effect.forEach(Array.range(0, 8), round)

          rounds.map((each) =>
            assert.deepStrictEqual(each, { away: false, home: true, hasTokens: false }),
          )
        }),
    )

    it.effect("an app that someone else wrote is told, and ends its own session", () =>
      Effect.gen(function* () {
        const { client, secret } = yield* Effect.flatMap(
          asAdmin("clients/create", {
            settings: {
              name: "Apache",
              redirectUris: [`${RealApp.address}/cb`],
              postLogoutRedirectUris: [],
              backchannelLogoutUri: `${RealApp.address}/cb?logout=backchannel`,
              isPublic: false,
              pkce: "Required",
              consent: "Implicit",
              access: ClientAccess.cases.Everyone.make({}),
            },
          }),
          Schema.decodeUnknownEffect(NewClient),
        )
        yield* RealApp.start({ id: client.id, secret: secret.value })
        const { id, page: home } = yield* withPassword("reader", passwordOf(0))
        const desk = yield* newPage
        const shown = yield* useApp(desk, "reader", passwordOf(0))
        const before = yield* atApp(desk)

        yield* visit(home, "/account")
        yield* setPassword(home, passwordOf(1), CHANGE)
        const changed = yield* isOutOfApp(desk)

        const again = yield* useApp(desk, "reader", passwordOf(1))
        const back = yield* atApp(desk)
        yield* asAdmin("users/update", { id, profile: profile("reader", true) })
        const disabled = yield* isOutOfApp(desk)

        assert.deepStrictEqual([shown, again], ["the app's own page", "the app's own page"])
        assert.deepStrictEqual([before, changed, back, disabled], [200, 302, 200, 302])
      }).pipe(Effect.scoped, Effect.provide(BunServices.layer)),
    )
  },
)
