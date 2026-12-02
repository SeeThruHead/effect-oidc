import { assert, layer } from "@effect/vitest"
import { Effect, Schema } from "effect"
import type { Page } from "playwright"
import { newPage, withPassword } from "./People.ts"
import { CHALLENGE, arriveAt, fill, press } from "./Pages.ts"
import {
  act,
  callback,
  frontEnd,
  origin,
  reactFrontEnd,
  Running,
  withAuthenticator,
} from "./Running.ts"

const PASSWORD = "a long enough password"

const Asked = Schema.Struct({ id: Schema.String })

const decodeAsked = Schema.decodeUnknownEffect(Asked)

const authorize = (prompt?: string) =>
  `${origin}/authorize?${new URLSearchParams({
    client_id: "app",
    response_type: "code",
    scope: "openid profile",
    redirect_uri: callback,
    state: "own",
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
    ...(prompt === undefined ? {} : { prompt }),
  })}`

const heading = (page: Page) => act(() => page.getByRole("heading").first().innerText())

const backInTheApp = (page: Page) => act(() => page.waitForURL(`${callback}?**`))

const signInWith = Effect.fnUntraced(function* (page: Page, username: string, password: string) {
  yield* fill(page, "Username", username)
  yield* fill(page, "Password", password)
  yield* press(page, "Sign in with a password")
})

const replay = (page: Page, api: string, step: string) =>
  act(() =>
    page.evaluate(
      async ([address, id]) => {
        const reply = await fetch(address, {
          method: "POST",
          credentials: "include",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ step: id, answer: { _tag: "KeepAccount" } }),
        })

        return reply.status
      },
      [api, step] as const,
    ),
  )

const frontEndAt = (name: string, slug: string, address: string) => {
  const atFrontEnd = Effect.fnUntraced(function* (page: Page, prompt?: string) {
    yield* act(() => page.goto(authorize(prompt)))
    yield* act(() => page.waitForURL(`${address}**`))
    yield* act(() => page.getByRole("heading").first().waitFor())
  })

  layer(Running.layerWith({ OIDC_FRONT_END: address, OIDC_PASSWORDS: "true" }), {
    timeout: "90 seconds",
    excludeTestServices: true,
  })(`a sign-in front end of your own, in ${name}`, (it) => {
    it.effect(
      "signs a person in by password, says when it did not match, and hides the interaction",
      () =>
        Effect.gen(function* () {
          yield* withPassword(`${slug}-ada`, PASSWORD)
          const page = yield* newPage
          yield* atFrontEnd(page)
          const shownAt = page.url()
          const first = yield* heading(page)
          yield* signInWith(page, `${slug}-ada`, "not the password")
          const problem = yield* act(() => page.getByRole("alert").innerText())
          yield* signInWith(page, `${slug}-ada`, PASSWORD)
          yield* backInTheApp(page)
          const returned = new URL(page.url())

          assert.strictEqual(shownAt, address)
          assert.strictEqual(first, "Sign in")
          assert.include(problem, "did not match")
          assert.strictEqual(returned.searchParams.get("state"), "own")
          assert.isNotNull(returned.searchParams.get("code"))
        }),
    )

    it.effect("offers to go on as who is signed in, and takes nothing twice from an old tab", () =>
      Effect.gen(function* () {
        const { page } = yield* withPassword(`${slug}-bea`, PASSWORD)
        const answered = act(() =>
          page.waitForResponse((response) => response.url().includes("/api/v1/interactions/")),
        )
        const [response] = yield* Effect.all([answered, atFrontEnd(page, "select_account")], {
          concurrency: "unbounded",
        })
        const body = yield* act(() => response.json())
        const { id } = yield* decodeAsked(body)
        const offered = yield* heading(page)
        yield* press(page, "Continue with this account")
        yield* backInTheApp(page)
        const replayed = yield* replay(page, response.url(), id)

        assert.strictEqual(offered, "You are signed in as A B")
        assert.strictEqual(replayed, 410)
      }),
    )

    it.effect("signs a person in with a passkey", () =>
      Effect.gen(function* () {
        const { newPerson, setupLink } = yield* Running
        const context = yield* newPerson
        const page = yield* act(() => context.newPage())
        yield* withAuthenticator(page)
        const link = yield* setupLink
        yield* act(() => page.goto(link))
        yield* press(page, "Continue")
        yield* arriveAt(page, "/account")
        yield* fill(page, "Name of the new passkey", "Desk key")
        yield* press(page, "Add a passkey")
        yield* act(() => page.getByRole("cell", { name: "Desk key", exact: true }).waitFor())
        yield* act(() => context.clearCookies())
        yield* atFrontEnd(page)
        yield* press(page, "Sign in with a passkey")
        yield* backInTheApp(page)

        assert.isNotNull(new URL(page.url()).searchParams.get("code"))
      }),
    )
  })
}

frontEndAt("plain HTML", "plain", frontEnd)

frontEndAt("React", "react", reactFrontEnd)
