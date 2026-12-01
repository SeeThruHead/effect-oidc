import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { withPassword, newPage } from "./People.ts"
import { CHALLENGE, press, signInWithPassword, visit } from "./Pages.ts"
import { act, callback, origin, Running } from "./Running.ts"

const PASSWORD = "a long enough password"

const authorize = (state: string): string =>
  `${origin}/authorize?${new URLSearchParams({
    client_id: "app",
    response_type: "code",
    scope: "openid",
    redirect_uri: callback,
    state,
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
  }).toString()}`

layer(Running.layerWith({ OIDC_SIGN_IN_TIME: "2 seconds" }), {
  timeout: "60 seconds",
  excludeTestServices: true,
})("a sign-in page left open too long, in a browser", (it) => {
  it.effect("is not wasted: the app's next request is finished with it, once", () =>
    Effect.gen(function* () {
      yield* withPassword("sleeper", PASSWORD)
      const page = yield* newPage
      yield* act(() => page.goto(authorize("first")))
      yield* Effect.sleep("3 seconds")
      yield* signInWithPassword(page, "sleeper", PASSWORD)
      yield* act(() => page.getByRole("heading", { name: "You are signed in" }).waitFor())
      const onward = yield* act(() =>
        page.getByRole("link", { name: "Go on" }).getAttribute("href"),
      )

      yield* act(() => page.goto(authorize("second")))
      yield* act(() => page.waitForURL(`${callback}?**`))
      const returned = new URL(page.url())
      yield* visit(page, "/account")
      const path = new URL(page.url()).pathname
      yield* press(page, "Sign out everywhere")
      yield* act(() => page.getByText("You are signed out").waitFor())
      yield* act(() => page.goto(authorize("third")))

      assert.strictEqual(onward, "/account")
      assert.strictEqual(returned.searchParams.get("state"), "second")
      assert.isNotNull(returned.searchParams.get("code"))
      assert.strictEqual(path, "/account")
      assert.include(page.url(), "/interaction/")
    }),
  )
})
