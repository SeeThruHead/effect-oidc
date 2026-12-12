import { assert, describe, layer } from "@effect/vitest"
import { Question } from "../interaction/Interaction.ts"
import { Context, DateTime, Effect, Layer, Option, Redacted, Ref } from "effect"
import { ApprovalGone, Backchannel, BackchannelUnavailable } from "../approval/Backchannel.ts"
import { DeviceCodeUnknown, Devices } from "../device/Devices.ts"
import { Reply, answer } from "../endpoint/Endpoint.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import { InteractionId, SessionToken } from "../identifier/Ids.ts"
import { InteractionGone, Interactions, type Shown } from "../interaction/Interactions.ts"
import { ConfirmationGone, EndSessionEndpoint } from "../logout/EndSessionEndpoint.ts"
import { ada, callback, clientWith, scopesNamed } from "../testing/Samples.ts"
import * as Web from "../testing/Web.ts"
import * as ApprovalRoutes from "./ApprovalRoutes.ts"
import { Authenticator, AuthenticatorError } from "./Authenticator.ts"
import * as DeviceRoutes from "./DeviceRoutes.ts"
import * as InteractionRoutes from "./InteractionRoutes.ts"
import * as LogoutRoutes from "./LogoutRoutes.ts"
import { Pages } from "./Pages.ts"

class Done extends Context.Service<Done, Ref.Ref<ReadonlyArray<unknown>>>()(
  "@effect-oidc/provider/pages/test/Done",
) {
  static readonly layer = Layer.effect(Done, Ref.make<ReadonlyArray<unknown>>([]))
}

const id = InteractionId.make("i".repeat(43))

const gone = "g".repeat(43)

const onward = "o".repeat(43)

const session = SessionToken.make("s".repeat(43))

const cookie = { cookie: `__Host-oidc-session=${session}` }

const shownAs = (interaction: string): Shown => {
  const base = {
    client: clientWith(),
    request: {
      client: clientWith().id,
      responseType: "code",
      target: { client: clientWith().id, redirectUri: callback, mode: "query" },
      scopes: scopesNamed("openid email"),
      prompts: [],
      ...(interaction.startsWith("h") ? { loginHint: "grace" } : {}),
    },
    details: ["Pay 5"],
    expiresAt: DateTime.makeUnsafe(0),
  }
  if (interaction.startsWith("a"))
    return { ...base, question: Question.cases.Account.make({ current: ada.id }) }
  if (interaction.startsWith("c"))
    return { ...base, question: Question.cases.Consent.make({ account: ada.id }) }

  return {
    ...base,
    question: interaction.startsWith("r")
      ? Question.cases.Login.make({ current: ada.id })
      : Question.cases.Login.make({}),
  }
}

const advanced = answer(Reply.cases.Redirect.make({ location: "/advanced" }))

const Behind = Layer.unwrap(
  Effect.map(Done, (done) => {
    const note = (...what: ReadonlyArray<unknown>) =>
      Effect.as(
        Ref.update(done, (all) => [...all, ...what]),
        advanced,
      )

    return Layer.mergeAll(
      Layer.mock(Interactions, {
        show: ({ interaction }) =>
          interaction === gone ? new InteractionGone() : Effect.succeed(shownAs(interaction)),
        signIn: (visit, details) => note("signIn", visit.session, details),
        keepAccount: ({ session: token }) => note("keep", token),
        consent: (_, scopes) => note("consent", scopes),
        deny: ({ interaction }) => note("deny", interaction),
      }),
      Layer.mock(EndSessionEndpoint, {
        nextOf: ({ interaction }) => {
          if (interaction === gone) return new ConfirmationGone()

          return Effect.succeed(
            interaction === onward ? Option.some("com.example.app:/out") : Option.none(),
          )
        },
        confirm: ({ call, interaction }) =>
          interaction === gone ? new ConfirmationGone() : note("confirm", call),
      }),
      Layer.mock(Devices, {
        verify: ({ code, session: token }) =>
          Option.isNone(code) ? new DeviceCodeUnknown() : note("device", code.value, token),
      }),
      Layer.mock(Backchannel, {
        verify: ({ approval, session: token }) => {
          if (approval === gone) return new ApprovalGone()

          return approval.startsWith("d")
            ? new BackchannelUnavailable({ cause: "down" })
            : note("approve", approval, token)
        },
      }),
      Layer.succeed(Authenticator, {
        check: ({ password, username }) => {
          if (username === "broken") return new AuthenticatorError({ cause: "broken" })

          return Effect.succeed(
            Redacted.value(password) === "right"
              ? Option.some({ account: ada.id, amr: ["pwd"] })
              : Option.none(),
          )
        },
      }),
    )
  }),
)

const Live = Layer.unwrap(
  Effect.map(Done, (done) =>
    Web.Web.serving(
      Layer.mergeAll(
        ApprovalRoutes.layer,
        DeviceRoutes.layer,
        InteractionRoutes.layer,
        LogoutRoutes.layer,
      ).pipe(
        Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
        Layer.provide(Pages.layer),
        Layer.provide(Behind),
        Layer.provide(Layer.succeed(Done, done)),
      ),
    ),
  ),
).pipe(Layer.provideMerge(Done.layer))

const done = Effect.flatMap(Done, (all) => Ref.getAndSet(all, []))

const idOf = (letter: string): string => letter.repeat(43)

const fields = (username: string, password: string) =>
  [
    ["username", username],
    ["password", password],
  ] as const

layer(Live)("the page of an interaction", (it) => {
  it.effect.each([
    ["i", ['action="/interaction/ID/sign-in"', 'action="/interaction/ID/deny"', 'value=""']],
    ["h", ['value="grace"']],
    ["r", ["You are signed in as ada"]],
    ["a", ["Continue as ada", 'action="/interaction/ID/keep"']],
    ["c", ["Allow The web app?", 'value="email"', "Pay 5", 'action="/interaction/ID/consent"']],
  ] as const)(
    "asks what is asked: %s",
    Effect.fn(function* ([letter, parts]) {
      const { body, headers, status } = yield* Web.send(`/interaction/${idOf(letter)}`)

      assert.strictEqual(status, 200)
      assert.include(headers.get("content-security-policy") ?? "", "script-src 'none'")
      parts.map((part) => assert.include(body, part.replace("ID", idOf(letter))))
    }),
  )

  it.effect("says so when it is gone", () =>
    Effect.gen(function* () {
      const pages = yield* Effect.all([
        Web.send(`/interaction/${gone}`),
        Web.post(`/interaction/${gone}/sign-in`, fields("ada", "right")),
      ])

      pages.map(({ body, status }) => {
        assert.strictEqual(status, 410)
        assert.include(body, "no longer open")
      })
    }),
  )

  it.effect("is an error when its address is none", () =>
    Effect.gen(function* () {
      const { status } = yield* Web.send("/interaction/short")

      assert.strictEqual(status, 500)
    }),
  )

  describe("signs in", () => {
    it.effect("who has the right password", () =>
      Effect.gen(function* () {
        const { headers, status } = yield* Web.post(
          `/interaction/${id}/sign-in`,
          fields("ada", "right"),
          cookie,
        )

        assert.strictEqual(status, 303)
        assert.strictEqual(headers.get("location"), "/advanced")
        assert.deepStrictEqual(yield* done, [
          "signIn",
          Option.some(session),
          { account: ada.id, amr: ["pwd"] },
        ])
      }),
    )

    it.effect("nobody else, and shows the form again", () =>
      Effect.gen(function* () {
        const wrong = yield* Web.post(`/interaction/${id}/sign-in`, fields("ada", "wrong"))
        const partial = yield* Web.post(`/interaction/${id}/sign-in`, [["username", "ada"]])
        const broken = yield* Web.post(`/interaction/${id}/sign-in`, fields("broken", "right"))

        assert.strictEqual(wrong.status, 401)
        assert.include(wrong.body, "That username or password is not right.")
        assert.deepStrictEqual([partial.status, broken.status], [500, 500])
        assert.deepStrictEqual(yield* done, [])
      }),
    )
  })

  it.effect("keeps the account, agrees to what was ticked, or declines", () =>
    Effect.gen(function* () {
      yield* Web.post(`/interaction/${id}/keep`, [], cookie)
      yield* Web.post(`/interaction/${id}/consent`, [
        ["scope", "openid"],
        ["scope", "not a scope"],
        ["scope", "email"],
      ])
      const { headers } = yield* Web.post(`/interaction/${id}/deny`)

      assert.strictEqual(headers.get("location"), "/advanced")
      assert.deepStrictEqual(yield* done, [
        "keep",
        Option.some(session),
        "consent",
        scopesNamed("openid email"),
        "deny",
        id,
      ])
    }),
  )
})

layer(Live)("the page of a sign-out", (it) => {
  it.effect("asks first, and then does it", () =>
    Effect.gen(function* () {
      const asked = yield* Web.send(`/logout/${id}`)
      const leading = yield* Web.send(`/logout/${onward}`)
      assert.include(asked.headers.get("content-security-policy") ?? "", "form-action 'self';")
      assert.include(
        leading.headers.get("content-security-policy") ?? "",
        "form-action 'self' https: com.example.app:;",
      )
      const { headers } = yield* Web.post(`/logout/${id}`, [], cookie)

      assert.include(asked.body, `action="/logout/${id}"`)
      assert.strictEqual(headers.get("location"), "/advanced")
      assert.deepStrictEqual(yield* done, ["confirm", { session }])
    }),
  )

  it.effect("says so when it is gone", () =>
    Effect.gen(function* () {
      const posted = yield* Web.post(`/logout/${gone}`)
      const asked = yield* Web.send(`/logout/${gone}`)

      assert.deepStrictEqual([posted.status, asked.status], [410, 410])
    }),
  )
})

layer(Live)("the page of a device", (it) => {
  it.effect("asks for the code, or has it from the link", () =>
    Effect.gen(function* () {
      const bare = yield* Web.send("/device")
      const linked = yield* Web.send("/device?user_code=BCDF-GHJK")

      assert.include(bare.body, 'value=""')
      assert.include(linked.body, 'value="BCDF-GHJK"')
      assert.strictEqual(bare.status, 200)
    }),
  )

  it.effect("takes the code as it was typed", () =>
    Effect.gen(function* () {
      const { headers } = yield* Web.post(
        "/device",
        [
          ["other", "nonsense"],
          ["user_code", "bcdf ghjk"],
        ],
        cookie,
      )

      assert.strictEqual(headers.get("location"), "/advanced")
      assert.deepStrictEqual(yield* done, ["device", "BCDFGHJK", Option.some(session)])
    }),
  )

  it.effect("shows the form again when it is not right", () =>
    Effect.gen(function* () {
      const wrong = yield* Web.post("/device", [["user_code", "nonsense"]])
      const none = yield* Web.post("/device")

      assert.deepStrictEqual([wrong.status, none.status], [404, 404])
      assert.include(wrong.body, "that code is not right")
      assert.include(wrong.body, 'value="nonsense"')
    }),
  )

  it.effect("says what became of it", () =>
    Effect.gen(function* () {
      const allowed = yield* Web.send("/device/allowed")
      const odd = yield* Web.send("/device/odd")

      assert.include(allowed.body, "Your device is connected")
      assert.deepStrictEqual([allowed.status, odd.status], [200, 500])
    }),
  )
})

layer(Live)("the page of an approval", (it) => {
  it.effect("leads to what is asked", () =>
    Effect.gen(function* () {
      const approval = idOf("p")
      const { headers } = yield* Web.send(`/approve/${approval}`, { headers: cookie })

      assert.strictEqual(headers.get("location"), "/advanced")
      assert.deepStrictEqual(yield* done, ["approve", approval, Option.some(session)])
    }),
  )

  it.effect("says so when it is gone, or cannot be shown", () =>
    Effect.gen(function* () {
      const over = yield* Web.send(`/approve/${gone}`)
      const down = yield* Web.send(`/approve/${idOf("d")}`)

      assert.deepStrictEqual([over.status, down.status], [404, 500])
      assert.include(over.body, "approval_gone")
    }),
  )

  it.effect("says what became of it", () =>
    Effect.gen(function* () {
      const late = yield* Web.send("/approve/done/late")

      assert.include(late.body, "That took too long")
    }),
  )
})

layer(
  InteractionRoutes.layerOptions({ stateCookie: true, certificateHeader: "x-cert" }).pipe(
    Layer.provide(Pages.layer),
  ),
)("what is served", (it) => {
  it.effect("leads to these pages, as it is set", () =>
    Effect.gen(function* () {
      const options = yield* HttpOptions

      assert.deepInclude(options, { stateCookie: true, certificateHeader: "x-cert" })
      assert.strictEqual(options.interactionUrl(id), `/interaction/${id}`)
      assert.strictEqual(options.logoutUrl(id), `/logout/${id}`)
      assert.include(options.errorPage({ code: "c", description: "what it is" }), "what it is")
      assert.include(options.loggedOutPage({ frames: [], next: undefined }), "signed out")
    }),
  )

  it.effect("sends a person to a front end of its own, with the interaction after the hash", () =>
    Effect.gen(function* () {
      const options = yield* Effect.provide(
        HttpOptions,
        InteractionRoutes.layerOptions({
          stateCookie: false,
          frontEnd: "https://login.example/",
        }).pipe(Layer.provide(Pages.layer)),
      )

      assert.strictEqual(options.interactionUrl(id), `https://login.example/#interaction=${id}`)
    }),
  )
})
