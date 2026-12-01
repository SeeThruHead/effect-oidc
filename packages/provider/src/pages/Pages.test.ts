import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { HttpServerResponse } from "effect/http"
import { leaveOnceLoaded } from "../internal/Scripts.ts"
import { clientWith, scopesNamed } from "../testing/Samples.ts"
import { Pages, logo, terms, type ConsentView, type SignInView } from "./Pages.ts"
import * as Problems from "./Problems.ts"
import { defaultTheme } from "./Theme.ts"

const pages = Pages.themed(defaultTheme)

const evil = '<script>"&'

const ESCAPED = "&#60;script&#62;&#34;&#38;"

const client = clientWith({ name: evil })

const signIn = (changes: Partial<SignInView> = {}): string =>
  pages.signIn({
    client,
    action: "/in",
    cancel: "/no",
    loginHint: "",
    again: undefined,
    keep: undefined,
    problem: undefined,
    ...changes,
  })

const consent = (changes: Partial<ConsentView> = {}): string =>
  pages.consent({
    client,
    account: "ada",
    scopes: scopesNamed("openid email"),
    details: [],
    action: "/yes",
    cancel: "/no",
    ...changes,
  })

describe("the sign-in page", () => {
  it("says which app it is for, and asks for a name and a password", () => {
    const page = signIn()

    assert.include(page, "<title>Sign in</title>")
    assert.include(page, `to continue to ${ESCAPED}`)
    assert.include(page, '<form method="post" action="/in">')
    assert.include(page, 'name="username" autocomplete="username" required autofocus value=""')
    assert.include(page, 'name="password" type="password"')
    assert.include(page, '<form method="post" action="/no"><button>Cancel</button></form>')
    assert.notInclude(page, 'role="alert"')
    assert.notInclude(page, "Continue as")
    assert.notInclude(page, "<script>")
  })

  it("fills in the hint, says what went wrong, and who is asked again", () => {
    const page = signIn({ loginHint: evil, problem: evil, again: evil })

    assert.include(page, `value="${ESCAPED}"`)
    assert.include(page, `<p role="alert">${ESCAPED}</p>`)
    assert.include(page, `You are signed in as ${ESCAPED}.`)
    assert.include(page, "Please sign in again")
  })

  it("offers to go on as the one who is signed in", () => {
    const page = signIn({ keep: { account: evil, action: "/keep" } })

    assert.include(
      page,
      `<form method="post" action="/keep"><button>Continue as ${ESCAPED}</button></form>`,
    )
  })
})

describe("the consent page", () => {
  it("asks for each scope", () => {
    const page = consent()

    assert.include(page, `Allow ${ESCAPED}?`)
    assert.include(page, "from ada.")
    assert.include(page, 'name="scope" value="openid" checked')
    assert.include(page, 'name="scope" value="email" checked')
    assert.include(page, '<button class="main" id="allow">Allow</button>')
    assert.notInclude(page, 'id="details"')
  })

  it("says what else is asked", () => {
    const page = consent({ details: ["Pay 5", evil] })

    assert.include(page, `<ul id="details"><li>Pay 5</li><li>${ESCAPED}</li></ul>`)
  })
})

describe("an app's own branding", () => {
  const url = "https://app.example/logo.png"

  it("is its logo, for dark rooms too", () => {
    const light = clientWith({ metadata: { logo_uri: url } })
    const both = clientWith({ metadata: { logo_uri: url, logo_dark_uri: `${url}?dark` } })
    const dark = clientWith({ metadata: { logo_dark_uri: url } })
    const image = `<img class="logo" src="${url}" alt="The web app">`

    assert.strictEqual(logo(light), image)
    assert.strictEqual(
      logo(both),
      `<picture><source media="(prefers-color-scheme: dark)" srcset="${url}?dark">${image}</picture>`,
    )
    assert.deepStrictEqual([dark, clientWith()].map(logo), ["", ""])
  })

  it("is its terms", () => {
    const policy = `<a href="${url}" rel="noopener">Privacy policy</a>`
    const service = `<a href="${url}" rel="noopener">Terms of service</a>`

    assert.strictEqual(
      terms(clientWith({ metadata: { policy_uri: url, tos_uri: url } })),
      `<p class="terms">${policy} · ${service}</p>`,
    )
    assert.strictEqual(
      terms(clientWith({ metadata: { policy_uri: url } })),
      `<p class="terms">${policy}</p>`,
    )
    assert.strictEqual(terms(clientWith()), "")
  })

  it("is none when it leads anywhere odd", () => {
    const odd = clientWith({ metadata: { logo_uri: "javascript:alert(1)", tos_uri: url } })

    assert.deepStrictEqual([logo(odd), terms(odd)], ["", ""])
  })
})

describe("the other pages", () => {
  it("ask for a device's code", () => {
    const page = pages.device({ action: "/device", code: evil, problem: evil })

    assert.include(page, `name="user_code" required`)
    assert.include(page, `value="${ESCAPED}"`)
    assert.include(page, `<p role="alert">${ESCAPED}</p>`)
  })

  it.each([
    ["allowed", "Your device is connected", "You allowed it"],
    ["denied", "Your device was not connected", "You did not allow it"],
    ["late", "That took too long", "That took too long"],
  ] as const)("say what became of it: %s", (result, device, approval) => {
    assert.include(pages.deviceDone(result), `<h1>${device}</h1>`)
    assert.include(pages.approvalDone(result), `<h1>${approval}</h1>`)
  })

  it("ask before signing out, and say so after", () => {
    const asked = pages.logout({ action: "/out" })
    const plain = pages.loggedOut({ frames: [], next: undefined })
    const going = pages.loggedOut({ frames: ["https://a.example/?a&b"], next: evil })

    assert.include(asked, '<form method="post" action="/out">')
    assert.include(plain, "You can close this page.")
    assert.notInclude(plain, "<script>")
    assert.include(going, '<iframe src="https://a.example/?a&#38;b" title="Signing out" hidden>')
    assert.include(going, `<a id="continue" href="${ESCAPED}">Continue</a>`)
    assert.include(going, `<script>${leaveOnceLoaded.code}</script>`)
  })

  it("say what went wrong", () => {
    const leading = pages.error({ code: "c", description: "d", title: "Done", next: "/on?a=1&b=2" })
    assert.include(leading, "<h1>Done</h1>")
    assert.include(leading, 'href="/on?a=1&#38;b=2"')
    const page = pages.error({ code: evil, description: evil })

    assert.include(page, `<p>${ESCAPED}</p><p><code>${ESCAPED}</code></p>`)
  })

  it.effect("are the default ones when nobody says otherwise", () =>
    Effect.gen(function* () {
      const own = yield* Pages
      const view = { code: "c", description: "d" }

      assert.strictEqual(own.error(view), pages.error(view))
      assert.deepStrictEqual(own.policy, { script: "'none'" })
    }).pipe(Effect.provide(Pages.layer)),
  )
})

describe("a problem", () => {
  const shown = Effect.fnUntraced(function* (problem: {
    readonly _tag: string
    readonly message: string
  }) {
    const response = yield* Problems.shown(pages)(Effect.fail(problem))
    const web = HttpServerResponse.toWeb(response)

    return { status: web.status, body: yield* Effect.promise(() => web.text()) }
  })

  it.effect.each(["InteractionGone", "ConfirmationGone"])(
    "that is %s is gone, in its own words",
    Effect.fn(function* (_tag) {
      const { body, status } = yield* shown({ _tag, message: "start again" })

      assert.strictEqual(status, 410)
      assert.include(body, "start again")
      assert.include(body, "interaction_gone")
    }),
  )

  it.effect("that nobody expected says no more than that", () =>
    Effect.gen(function* () {
      const { body, status } = yield* shown({ _tag: "Broken", message: "the disk is full" })

      assert.strictEqual(status, 500)
      assert.include(body, "try again in a moment")
      assert.notInclude(body, "disk")
    }),
  )

  it.effect("that is none is passed on", () =>
    Effect.gen(function* () {
      const response = HttpServerResponse.empty({ status: 204 })
      const passed = yield* Problems.shown(pages)(Effect.succeed(response))

      assert.strictEqual(passed, response)
    }),
  )
})
