import { assert, layer } from "@effect/vitest"
import { ClientAccess } from "../src/clients/Clients.ts"
import { Effect, Schedule, Schema } from "effect"
import type { Page } from "playwright"
import { asAdmin, profile, withPassword } from "./People.ts"
import { CHALLENGE, press } from "./Pages.ts"
import { Running, act, origin } from "./Running.ts"

const PASSWORD = "one password for three apps"

const APPS = ["mail", "wiki", "photos"] as const

class NotTold extends Schema.TaggedError<NotTold, { readonly brand: unique symbol }>()("NotTold", {
  how: Schema.String,
}) {}

const Made = Schema.Struct({ client: Schema.Struct({ id: Schema.String }) })

const register = (name: string) =>
  Effect.flatMap(
    asAdmin("clients/create", {
      settings: {
        name,
        redirectUris: [`${origin}/apps/${name}/callback`],
        postLogoutRedirectUris: [],
        backchannelLogoutUri: `${origin}/apps/${name}/back`,
        frontchannelLogoutUri: `${origin}/apps/${name}/front`,
        isPublic: true,
        pkce: "Required",
        consent: "Implicit",
        access: ClientAccess.cases.Everyone.make({}),
      },
    }),
    Schema.decodeUnknownEffect(Made),
  )

const authorize = (client: string, name: string) =>
  `${origin}/authorize?${new URLSearchParams({
    client_id: client,
    response_type: "code",
    scope: "openid",
    redirect_uri: `${origin}/apps/${name}/callback`,
    state: name,
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
  })}`

const opens = Effect.fnUntraced(function* (page: Page, client: string, name: string) {
  yield* act(() => page.goto(authorize(client, name)))
  const reached = new URL(page.url())

  return reached.pathname === `/apps/${name}/callback` && reached.searchParams.has("code")
})

const toldOf = (how: string) =>
  Effect.map(
    Effect.flatMap(Running, ({ told }) => told),
    (all) =>
      all.filter((each) => each.startsWith(`${how} `)).map((each) => each.slice(how.length + 1)),
  )

const toldAll = (how: string, count: number) =>
  toldOf(how).pipe(
    Effect.filterOrFail(
      (names) => APPS.every((name) => names.filter((each) => each === name).length >= count),
      () => new NotTold({ how }),
    ),
    Effect.retry({ times: 50, schedule: Schedule.spaced("100 millis") }),
  )

layer(Running.layer, { timeout: "90 seconds", excludeTestServices: true })(
  "one sign-in for an organisation's apps",
  (it) => {
    it.effect(
      "opens three apps without asking again, and signing out of one, or being disabled, ends all three",
      () =>
        Effect.gen(function* () {
          const made = yield* Effect.forEach(APPS, register)
          const clients = made.map(({ client }) => client.id)
          const { id, page } = yield* withPassword("everywhere", PASSWORD)
          const opened = yield* Effect.forEach(APPS, (name, index) =>
            opens(page, clients[index] ?? "", name),
          )
          yield* act(() => page.goto(`${origin}/end-session?client_id=${clients[0] ?? ""}`))
          yield* press(page, "Sign out")
          yield* act(() => page.getByText("You are signed out").waitFor())
          const back = yield* toldAll("back", 1)
          const front = yield* toldAll("front", 1)
          const afterwards = yield* opens(page, clients[1] ?? "", "wiki")

          yield* act(() => page.goto(`${origin}/account`))
          yield* act(() => page.getByLabel("Username", { exact: true }).first().fill("everywhere"))
          yield* act(() => page.getByLabel("Password", { exact: true }).first().fill(PASSWORD))
          yield* press(page, "Sign in with a password")
          yield* act(() => page.waitForURL(`${origin}/account`))
          const again = yield* Effect.forEach(APPS, (name, index) =>
            opens(page, clients[index] ?? "", name),
          )
          yield* asAdmin("users/update", { id, profile: profile("everywhere", true) })
          const disabled = yield* toldAll("back", 2)

          assert.deepStrictEqual(opened, [true, true, true])
          assert.includeMembers([...back], [...APPS])
          assert.includeMembers([...front], [...APPS])
          assert.isFalse(afterwards)
          assert.deepStrictEqual(again, [true, true, true])
          assert.includeMembers([...disabled], [...APPS])
        }),
    )
  },
)
