import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import type { Page } from "playwright"
import { Running, act, callback, origin, withAuthenticator } from "./Running.ts"

const authorize = `${origin}/authorize?${new URLSearchParams({
  client_id: "app",
  response_type: "code",
  scope: "openid profile",
  redirect_uri: callback,
  state: "s",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  code_challenge_method: "S256",
}).toString()}`

const press = (page: Page, name: string) => act(() => page.getByRole("button", { name }).click())

const heading = (page: Page) => act(() => page.getByRole("heading").first().innerText())

layer(Running.layer, { timeout: "60 seconds", excludeTestServices: true })(
  "the product in a browser",
  (it) => {
    it.effect(
      "an admin sets up, adds a passkey, signs out everywhere, and signs in to an app with it",
      () =>
        Effect.gen(function* () {
          const { newPerson, setupLink } = yield* Running
          const context = yield* newPerson
          const page = yield* act(() => context.newPage())
          yield* withAuthenticator(page)

          const link = yield* setupLink
          yield* act(() => page.goto(link))
          yield* press(page, "Continue")
          yield* act(() => page.waitForURL(`${origin}/account`))
          const before = yield* heading(page)

          yield* act(() => page.getByLabel("Name of the new passkey").fill("Desk key"))
          yield* press(page, "Add a passkey")
          yield* act(() => page.getByText("Desk key").waitFor())

          yield* press(page, "Sign out everywhere")
          yield* act(() => page.getByText("You are signed out").waitFor())
          yield* act(() => page.goto(`${origin}/account`))
          const signedOut = yield* act(() => page.getByText("signed_out").count())

          yield* act(() => page.goto(authorize))
          yield* press(page, "Sign in with a passkey")
          yield* act(() => page.waitForURL(`${callback}?**`))
          const returned = new URL(page.url())

          yield* act(() => page.goto(link))
          yield* press(page, "Continue")
          const reused = yield* act(() => page.getByText("link_gone").count())

          assert.strictEqual(before, "admin")
          assert.strictEqual(signedOut, 1)
          assert.strictEqual(returned.searchParams.get("state"), "s")
          assert.isNotNull(returned.searchParams.get("code"))
          assert.strictEqual(reused, 1)
        }),
    )

    it.effect("someone without a passkey is told so and can cancel back to the app", () =>
      Effect.gen(function* () {
        const { newPerson } = yield* Running
        const context = yield* newPerson
        const page = yield* act(() => context.newPage())
        yield* act(() => page.goto(authorize))
        const title = yield* heading(page)
        yield* press(page, "Cancel")
        yield* act(() => page.waitForURL(`${callback}?**`))

        assert.strictEqual(title, "Sign in")
        assert.strictEqual(new URL(page.url()).searchParams.get("error"), "access_denied")
      }),
    )
  },
)
