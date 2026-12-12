import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { Checked, Checker, type Asking } from "@effect-oidc/provider/steps/Checker"
import { Answer, Prompt } from "@effect-oidc/provider/steps/Step"
import { clientWith } from "@effect-oidc/provider/testing/Samples"
import { BunServices } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Ref, Schema } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import * as StepChecker from "../src/access/StepChecker.ts"
import { originsBeside } from "../src/app/FrontEndSettings.ts"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import { NewPassword, Passwords } from "../src/passwords/Passwords.ts"
import { Users } from "../src/users/Users.ts"
import { Username } from "../src/users/User.ts"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { LinkMail } from "../src/mail/LinkMail.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const decodePassword = Schema.decodeEffect(NewPassword)

const RIGHT = "the right password, long"

const asking: Asking = {
  app: clientWith(),
  loginHint: Option.none(),
  address: Option.some("192.0.2.9"),
  agent: "a browser",
}

const tried = (username: string, password: string, code?: string) =>
  Effect.flatMap(Checker, (checker) =>
    checker.answer(
      asking,
      null,
      Answer.cases.Password.make({
        username,
        password: Redacted.make(password),
        ...(code === undefined ? {} : { code: Redacted.make(code) }),
      }),
    ),
  )

const frontEndOf = (issuer: string, frontEnd: string) =>
  Effect.provide(
    Settings,
    Product.configured({ OIDC_ISSUER: issuer, OIDC_FRONT_END: frontEnd }),
  ).pipe(
    Effect.map(({ frontEnd: kept }) => Option.getOrNull(kept)),
    Effect.catchTag("SettingsInvalid", ({ setting }) => Effect.succeed(setting)),
  )

const WithPasswords = StepChecker.layer.pipe(
  Layer.provideMerge(Product.layerWith({ OIDC_PASSWORDS: "true" })),
)

describe("signing in to the product through the API", () => {
  layer(WithPasswords)("with passwords", (it) => {
    it.effect(
      "checks the password, with a code where one is given, and says what did not match",
      () =>
        Effect.gen(function* () {
          const users = yield* Users
          const passwords = yield* Passwords
          const checker = yield* Checker
          const ada = yield* users.create(profile("api-ada"))
          const password = yield* Effect.orDie(decodePassword(RIGHT))
          yield* passwords.set(ada.id, password)
          const begun = yield* checker.begin(asking)
          const right = yield* tried("api-ada", RIGHT)
          const withCode = yield* tried("api-ada", RIGHT, "123456")
          const wrong = yield* tried("api-ada", "not it at all")
          const other = yield* checker.answer(
            asking,
            null,
            Answer.cases.Recovery.make({
              code: Redacted.make("x"),
            }),
          )
          const audit = yield* AuditLog
          const logged = yield* audit.all

          assert.deepStrictEqual(
            begun,
            Prompt.cases.SignIn.make({
              methods: ["passkey", "password", "code"],
            }),
          )
          assert.deepStrictEqual(
            [right, withCode].map((each) =>
              Checked.$is("Checked")(each) ? each.verified.account : "",
            ),
            [ada.id, ada.id],
          )
          assert.include(JSON.stringify(wrong), "not_matched")
          assert.include(JSON.stringify(other), "not_allowed")
          assert.isTrue(logged.some(({ event }) => AuditEvent.guards.SignInFailed(event)))
        }),
    )
  })

  layer(StepChecker.layer.pipe(Layer.provideMerge(Product.layer)))("without passwords", (it) => {
    it.effect("offers passkeys, and no password", () =>
      Effect.gen(function* () {
        const checker = yield* Checker
        const password = yield* tried("anyone", RIGHT)

        assert.deepStrictEqual(
          yield* checker.begin(asking),
          Prompt.cases.SignIn.make({
            methods: ["passkey"],
          }),
        )
        assert.include(JSON.stringify(password), "not_allowed")
        const mailed = yield* checker.answer(
          asking,
          null,
          Answer.cases.EmailLink.make({ address: "a@b.c" }),
        )
        assert.include(JSON.stringify(mailed), "not_allowed")
      }),
    )

    it.effect("gives a passkey's challenge as a step, and refuses one it does not know", () =>
      Effect.gen(function* () {
        const checker = yield* Checker
        const challenged = yield* checker.answer(asking, null, Answer.cases.PasskeyOptions.make({}))
        const unknown = yield* checker.answer(
          asking,
          null,
          Answer.cases.Passkey.make({
            assertion: { id: "nobody", response: {} },
          }),
        )

        assert.strictEqual(
          Checked.$is("Pending")(challenged) ? challenged.prompt._tag : "",
          "PasskeyChallenge",
        )
        assert.include(JSON.stringify(challenged), "challenge")
        assert.include(JSON.stringify(unknown), "not_matched")
      }),
    )
  })
})

const asked = Ref.makeUnsafe<ReadonlyArray<string>>([])

const Mailing = Layer.mock(LinkMail, {
  isOn: true,
  ask: (address, place) =>
    Ref.update(asked, (all) => [...all, `${address} ${Option.getOrElse(place, () => "")}`]),
})

layer(
  StepChecker.layer.pipe(
    Layer.provide(Mailing),
    Layer.provideMerge(Product.layerWith({ OIDC_EMAIL_SIGN_IN: "true" })),
  ),
)("signing in through the API by mail", (it) => {
  it.effect("offers a link, and says the same whether or not the address has an account", () =>
    Effect.gen(function* () {
      const checker = yield* Checker
      const users = yield* Users
      yield* users.create(profile("api-mail"))
      const known = yield* checker.answer(
        asking,
        null,
        Answer.cases.EmailLink.make({
          address: "api-mail@example.com",
        }),
      )
      const unknown = yield* checker.answer(
        asking,
        null,
        Answer.cases.EmailLink.make({
          address: "nobody@example.com",
        }),
      )

      assert.deepStrictEqual(
        yield* checker.begin(asking),
        Prompt.cases.SignIn.make({
          methods: ["passkey", "email_link"],
        }),
      )
      assert.deepStrictEqual(known, unknown)
      assert.deepStrictEqual(
        known,
        Checked.Pending({ prompt: Prompt.cases.LinkSent.make({}), state: null }),
      )
      assert.deepStrictEqual(yield* Ref.get(asked), [
        "api-mail@example.com 192.0.2.9",
        "nobody@example.com 192.0.2.9",
      ])
    }),
  )
})

layer(StepChecker.layer.pipe(Layer.provideMerge(Product.layerWith({ OIDC_OPEN_SIGN_UP: "true" }))))(
  "signing up through the API",
  (it) => {
    it.effect("makes the account and signs it in, and says when a name is taken or wrong", () =>
      Effect.gen(function* () {
        const checker = yield* Checker
        const users = yield* Users
        const join = (username: string) =>
          checker.answer(
            asking,
            null,
            Answer.cases.SignUp.make({
              username,
              firstName: "New",
              lastName: "Comer",
            }),
          )
        const joined = yield* join("Newcomer ")
        const again = yield* join("newcomer")
        const wrong = yield* join("no spaces allowed")
        const made = yield* users.named(Username.make("newcomer"))

        assert.deepStrictEqual(
          yield* checker.begin(asking),
          Prompt.cases.SignIn.make({
            methods: ["passkey", "sign_up"],
          }),
        )
        assert.strictEqual(
          Checked.$is("Checked")(joined) ? joined.verified.account : "",
          Option.getOrThrow(made).id,
        )
        assert.include(JSON.stringify(again), "belongs to someone else")
        assert.include(JSON.stringify(wrong), "not_allowed")
      }),
    )
  },
)

describe("a front end of the product's own", () => {
  layer(BunServices.layer)("set by OIDC_FRONT_END", (it) => {
    it.effect(
      "sits on the issuer's host, or beside it under the same domain, and nowhere else",
      () =>
        Effect.gen(function* () {
          const issuer = "https://id.example.com"
          const placed = yield* Effect.forEach(
            [
              [issuer, "https://id.example.com/ui/"],
              [issuer, "https://login.example.com/"],
              [issuer, "https://login.other.com/"],
              [issuer, "http://login.example.com/"],
              [issuer, "https://login.example.com/#x"],
              [issuer, "nonsense"],
              ["https://example.com", "https://login.example.com/"],
            ] as const,
            ([own, frontEnd]) => frontEndOf(own, frontEnd),
          )

          assert.deepStrictEqual(placed, [
            "https://id.example.com/ui/",
            "https://login.example.com/",
            "OIDC_FRONT_END",
            "OIDC_FRONT_END",
            "OIDC_FRONT_END",
            "OIDC_FRONT_END",
            "OIDC_FRONT_END",
          ])
        }),
    )

    it.effect("is let in by the API only where it is not the issuer's own origin", () =>
      Effect.sync(() => {
        const issuer = Issuer.make("https://id.example.com")

        assert.deepStrictEqual(
          [
            originsBeside(issuer, Option.some("https://login.example.com/")),
            originsBeside(issuer, Option.some("https://id.example.com/ui/")),
            originsBeside(issuer, Option.none()),
          ],
          [["https://login.example.com"], [], []],
        )
      }),
    )
  })
})

layer(
  Product.configured({ OIDC_FRONT_END: "https://id.example/ui/" }).pipe(
    Layer.provideMerge(BunServices.layer),
  ),
)("the product with a front end of its own", (it) => {
  it.effect("sends people to it, and serves the API it talks to", () =>
    Effect.gen(function* () {
      const settings = yield* Settings
      const { handler } = HttpRouter.toWebHandler(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, settings)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
        { disableLogger: true },
      )
      const described = yield* Effect.promise(() =>
        handler(new Request(`${Product.origin}/api/v1/openapi.json`)),
      )

      assert.strictEqual(described.status, 200)
      assert.deepStrictEqual(Option.getOrNull(settings.frontEnd), "https://id.example/ui/")
    }),
  )
})
