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

const press = (page: Page, name: string) =>
  act(() => page.getByRole("button", { name, exact: true }).click())

const visit = (page: Page, path: string) => act(() => page.goto(`${origin}${path}`))

const arriveAt = (page: Page, path: string) => act(() => page.waitForURL(`${origin}${path}`))

const fill = (page: Page, label: string, value: string) =>
  act(() => page.getByLabel(label, { exact: true }).fill(value))

const heading = (page: Page) => act(() => page.getByRole("heading").first().innerText())

const linkTo = (page: Page, name: string) =>
  act(() => page.getByRole("link", { name, exact: true }).count())

const problem = (page: Page) => act(() => page.getByRole("alert").last().innerText())

const shownOnce = (page: Page) => act(() => page.locator("output").innerText())

const setUp = Effect.fnUntraced(function* (page: Page, link: string) {
  yield* withAuthenticator(page)
  yield* act(() => page.goto(link))
  yield* press(page, "Continue")
  yield* arriveAt(page, "/account")
  yield* fill(page, "Name of the new passkey", "Desk key")
  yield* press(page, "Add a passkey")
  yield* act(() => page.getByRole("cell", { name: "Desk key", exact: true }).waitFor())
})

const signInHere = Effect.fnUntraced(function* (page: Page) {
  yield* visit(page, "/account")
  yield* arriveAt(page, "/sign-in")
  yield* press(page, "Sign in with a passkey")
  yield* arriveAt(page, "/account")
})

const signInWithPassword = Effect.fnUntraced(function* (
  page: Page,
  username: string,
  password: string,
) {
  yield* fill(page, "Username", username)
  yield* fill(page, "Password", password)
  yield* press(page, "Sign in with a password")
})

const callRpc = Effect.fnUntraced(function* (page: Page, tag: string, payload: unknown) {
  yield* visit(page, "/account")

  return yield* act(() =>
    page.evaluate(
      async ([name, sent]) => {
        const reply = await fetch("/api/rpc", {
          method: "POST",
          headers: { "content-type": "application/ndjson" },
          body: `${JSON.stringify({ _tag: "Request", id: "1", tag: name, payload: sent, headers: [] })}\n`,
        })

        return reply.text()
      },
      [tag, payload] as const,
    ),
  )
})

layer(Running.layer, { timeout: "60 seconds", excludeTestServices: true })(
  "the product in a browser",
  (it) => {
    it.effect(
      "an admin sets up, signs in with a passkey, and manages groups, people and apps",
      () =>
        Effect.gen(function* () {
          const { newPerson, setupLink } = yield* Running
          const context = yield* newPerson
          const page = yield* act(() => context.newPage())
          const link = yield* setupLink
          yield* setUp(page, link)

          const photo = yield* act(() => page.screenshot())
          yield* act(() =>
            page
              .getByLabel("A new picture", { exact: true })
              .setInputFiles({ name: "me.png", mimeType: "image/png", buffer: photo }),
          )
          yield* press(page, "Use this picture")
          const pictured = page.getByAltText("Your picture", { exact: true })
          yield* act(() => pictured.waitFor())
          const side = yield* act(() =>
            pictured.evaluate((image) =>
              image instanceof HTMLImageElement ? image.decode().then(() => image.naturalWidth) : 0,
            ),
          )

          yield* press(page, "Remove passkey")
          const lastPasskey = yield* act(() => page.getByText("add another passkey").count())
          yield* visit(page, "/account")
          yield* press(page, "Sign out everywhere")
          yield* act(() => page.getByText("You are signed out").waitFor())

          yield* act(() => page.goto(authorize))
          yield* press(page, "Sign in with a passkey")
          yield* act(() => page.waitForURL(`${callback}?**`))
          const returned = new URL(page.url())

          yield* act(() => page.goto(link))
          yield* press(page, "Continue")
          const reused = yield* act(() => page.getByText("link_gone").count())

          yield* act(() => context.clearCookies())
          yield* signInHere(page)

          yield* visit(page, "/admin/groups")
          yield* fill(page, "Name", "crew")
          yield* press(page, "Add")
          yield* act(() => page.getByRole("link", { name: "crew", exact: true }).waitFor())

          yield* visit(page, "/admin/people")
          yield* fill(page, "Username", "Not Valid")
          yield* fill(page, "First name", "Grace")
          yield* press(page, "Add")
          const refusal = yield* problem(page)
          const kept = yield* act(() => page.getByLabel("First name", { exact: true }).inputValue())
          yield* fill(page, "Username", "grace")
          yield* act(() => page.getByLabel("crew", { exact: true }).check())
          yield* press(page, "Add")
          yield* act(() => page.waitForURL(`${origin}/admin/people/*`))
          const person = yield* heading(page)
          yield* press(page, "Make a sign-in link")
          const invitation = yield* shownOnce(page)

          yield* visit(page, "/admin/apis")
          yield* fill(page, "Name", "Notes")
          yield* fill(page, "Identifier, usually its address", "notes")
          yield* fill(page, "Scopes, one per line", "notes:read")
          yield* press(page, "Add")
          const notAddress = yield* problem(page)
          yield* fill(page, "Identifier, usually its address", "https://notes.example")
          yield* press(page, "Add")
          yield* act(() => page.getByRole("link", { name: "Notes", exact: true }).click())
          yield* act(() => page.locator("textarea[name=scopes]").fill("email"))
          yield* press(page, "Save")
          const takenScope = yield* problem(page)

          yield* visit(page, "/admin/apps")
          yield* fill(page, "Name", "Sprocket two")
          yield* fill(page, "Callback addresses, one per line", "https://two.example/cb")
          yield* act(() => page.getByLabel("notes:read (Notes)", { exact: true }).check())
          yield* press(page, "Add")
          const secret = yield* shownOnce(page)
          yield* act(() => page.getByRole("link", { name: "Done" }).click())
          yield* act(() => page.waitForURL(`${origin}/admin/apps/*`))
          yield* press(page, "Make a new secret")
          const second = yield* shownOnce(page)
          yield* act(() => page.getByRole("link", { name: "Done" }).click())
          yield* act(() =>
            page.getByRole("link", { name: "Send people and groups to this app" }).click(),
          )
          yield* fill(page, "SCIM address", "https://localhost:1/scim")
          yield* press(page, "Save")
          const tokenless = yield* problem(page)
          yield* fill(page, "Token (leave empty to keep the one it has)", "t0ken")
          yield* press(page, "Save")
          yield* press(page, "Run now")
          yield* act(() => page.getByText("the app could not list its people").waitFor())
          yield* press(page, "Stop provisioning")
          const stopped = yield* act(() => page.getByText("Last run").count())
          yield* visit(page, "/admin/audit")
          const audited = yield* act(() => page.getByText("changed the app").count())
          const exported = yield* act(() => context.request.get(`${origin}/admin/audit.ndjson`))
          const exportedText = yield* act(() => exported.text())

          yield* visit(page, "/admin/sign-ups")
          yield* fill(page, "For how many days", "900")
          yield* press(page, "Make a link")
          const tooLong = yield* problem(page)
          yield* fill(page, "For how many days", "2")
          yield* act(() => page.getByLabel("crew", { exact: true }).check())
          yield* press(page, "Make a link")
          const signUpLink = yield* shownOnce(page)
          const arriving = yield* newPerson
          const newcomer = yield* act(() => arriving.newPage())
          yield* visit(newcomer, "/sign-up")
          const notOpen = yield* act(() => newcomer.getByText("ask for a sign-up link").count())
          yield* act(() => newcomer.goto(signUpLink))
          yield* fill(newcomer, "Username", "grace")
          yield* press(newcomer, "Sign up")
          const usernameTaken = yield* problem(newcomer)
          yield* fill(newcomer, "Username", "linus")
          yield* press(newcomer, "Sign up")
          yield* arriveAt(newcomer, "/account")
          const welcomed = yield* heading(newcomer)

          const created = yield* callRpc(page, "clients.list", null)
          const invited = yield* newPerson
          const visitor = yield* act(() => invited.newPage())
          yield* act(() => visitor.goto(invitation))
          yield* press(visitor, "Continue")
          yield* arriveAt(visitor, "/account")
          const adminLinks = yield* linkTo(visitor, "People")
          yield* visit(visitor, "/admin/people")
          const keptOut = yield* act(() => visitor.getByText("not_allowed").count())
          const refusedRpc = yield* callRpc(visitor, "clients.list", null)

          yield* fill(visitor, "New password, at least 12 characters", "grace's long one")
          yield* press(visitor, "Set a password")
          yield* act(() => visitor.getByRole("button", { name: "Change the password" }).waitFor())
          const elsewhere = yield* newPerson
          const other = yield* act(() => elsewhere.newPage())
          yield* act(() => other.goto(authorize))
          yield* signInWithPassword(other, "grace", "not the one")
          const mismatch = yield* act(() => other.getByText("That did not match").count())
          yield* signInWithPassword(other, "grace", "grace's long one")
          yield* act(() => other.waitForURL(`${callback}?**`))
          const passwordCode = new URL(other.url()).searchParams.get("code")

          assert.strictEqual(mismatch, 1)
          assert.isNotNull(passwordCode)
          assert.strictEqual(lastPasskey, 1)
          assert.strictEqual(returned.searchParams.get("state"), "s")
          assert.isNotNull(returned.searchParams.get("code"))
          assert.strictEqual(reused, 1)
          assert.include(refusal, "check the username")
          assert.strictEqual(kept, "Grace")
          assert.strictEqual(person, "Grace")
          assert.match(secret, /^[\w-]{43}$/)
          assert.match(second, /^[\w-]{43}$/)
          assert.notStrictEqual(secret, second)
          assert.strictEqual(side, 256)
          assert.include(exportedText, '"_tag":"AppChanged"')
          assert.include(tooLong, "1 to 90 days")
          assert.strictEqual(notOpen, 1)
          assert.include(usernameTaken, "belongs to someone else")
          assert.strictEqual(welcomed, "linus")
          assert.include(notAddress, "an absolute URI")
          assert.include(takenScope, "the scope email is already in use")
          assert.include(tokenless, "needs its token")
          assert.strictEqual(stopped, 0)
          assert.strictEqual(audited, 4)
          assert.include(created, "Sprocket two")
          assert.strictEqual(adminLinks, 0)
          assert.strictEqual(keptOut, 1)
          assert.include(refusedRpc, "NotAllowed")
          assert.notInclude(refusedRpc, "Sprocket two")
        }),
    )

    it.effect("someone without a passkey is told so and can cancel back to the app", () =>
      Effect.gen(function* () {
        const { newPerson } = yield* Running
        const context = yield* newPerson
        const page = yield* act(() => context.newPage())
        yield* act(() => page.goto(authorize))
        const title = yield* heading(page)
        const logo = page.getByAltText("Test ID", { exact: true })
        const width = yield* act(() =>
          logo.evaluate((image) => (image instanceof HTMLImageElement ? image.naturalWidth : 0)),
        )
        yield* press(page, "Cancel")
        yield* act(() => page.waitForURL(`${callback}?**`))

        assert.strictEqual(title, "Sign in")
        assert.strictEqual(width, 40)
        assert.strictEqual(new URL(page.url()).searchParams.get("error"), "access_denied")
      }),
    )

    it.effect("a page elsewhere cannot use a person's sign-in", () =>
      Effect.gen(function* () {
        const { newPerson } = yield* Running
        const context = yield* newPerson
        const reply = yield* act(() =>
          context.request.post(`${origin}/admin/people`, {
            headers: { origin: "https://evil.example", "sec-fetch-site": "cross-site" },
            form: { username: "mallory" },
          }),
        )

        assert.strictEqual(reply.status(), 403)
      }),
    )
  },
)
