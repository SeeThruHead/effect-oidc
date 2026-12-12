import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { SmtpRefused } from "@effect-oidc/smtp/Conversation"
import { HeaderText, MailAddress, type Mail } from "@effect-oidc/smtp/Mail"
import { Mailer } from "@effect-oidc/smtp/Mailer"
import { assert, layer } from "@effect/vitest"
import { Context, Effect, Layer, Ref } from "effect"
import { TestClock } from "effect/testing"
import { SignInLog } from "../src/access/SignInLog.ts"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { Notices } from "../src/mail/Notices.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const from = { name: HeaderText.make("ID"), address: MailAddress.make("id@example.com") }

class Postbox extends Context.Service<Postbox, Ref.Ref<ReadonlyArray<Mail>>>()(
  "@effect-oidc/product/test/NoticePostbox",
) {
  static readonly layer = Layer.effect(Postbox, Ref.make<ReadonlyArray<Mail>>([]))
}

const refused = new SmtpRefused({ step: "RCPT", code: 550, text: "no such person" })

const FakeMailer = Layer.effect(
  Mailer,
  Effect.map(Postbox, (sent) =>
    Mailer.of({
      send: Effect.fnUntraced(function* (mail) {
        if (mail.to.startsWith("refused")) return yield* refused

        yield* Ref.update(sent, (all) => [...all, mail])
      }),
    }),
  ),
)

const posting = (changes: Readonly<Record<string, string>>) =>
  Layer.fresh(SignInLog.layer).pipe(
    Layer.provideMerge(Notices.layer(from)),
    Layer.provide([FakeMailer, Secrets.layer]),
    Layer.provideMerge(Postbox.layer),
    Layer.provideMerge(Product.layerWith(changes)),
  )

const desk = { address: "192.0.2.1", agent: "Desk browser" }

const phone = { address: "192.0.2.9", agent: "Phone\r\nbrowser" }

const arrive = Effect.fnUntraced(function* (name: string, seen: typeof desk) {
  const users = yield* Users
  const signInLog = yield* SignInLog
  const all = yield* users.list
  const user = all.find(({ username }) => username === name) ?? (yield* users.create(profile(name)))
  yield* signInLog.record(AuditEvent.cases.SignedIn.make({ method: "passkey" }), user.id, seen)
  yield* TestClock.withLive(Effect.sleep("30 millis"))

  return user
})

const mailsTo = Effect.fnUntraced(function* (name: string) {
  const sent = yield* Effect.flatMap(Postbox, Ref.get)

  return sent.filter(({ to }) => to === `${name}@example.com`)
})

layer(posting({ OIDC_SIGN_IN_NOTICES: "true" }))("sign-in notices", (it) => {
  it.effect("go out for somewhere new, not for the first sign-in or a known browser", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const user = yield* arrive("nora", desk)
      const first = yield* mailsTo("nora")
      yield* arrive("nora", desk)
      const known = yield* mailsTo("nora")
      yield* arrive("nora", phone)
      yield* arrive("nora", phone)
      const fresh = yield* mailsTo("nora")
      const events = yield* audit.ofAccount(user.id)

      assert.deepStrictEqual([first.length, known.length, fresh.length], [0, 0, 1])
      assert.include(fresh[0]?.text, "Address: 192.0.2.9")
      assert.include(fresh[0]?.text, "Browser: Phone browser\r\n")
      assert.strictEqual(events.length, 4)
    }),
  )

  it.effect("do not go to somebody else for what another person did", () =>
    Effect.gen(function* () {
      yield* arrive("olga", desk)
      yield* arrive("piet", phone)

      assert.deepStrictEqual(yield* mailsTo("olga"), [])
      assert.deepStrictEqual(yield* mailsTo("piet"), [])
    }),
  )

  it.effect("are dropped once refused, and a sign-in goes on", () =>
    Effect.gen(function* () {
      yield* arrive("refused", desk)
      yield* arrive("refused", phone)

      assert.deepStrictEqual(yield* mailsTo("refused"), [])
    }),
  )
})

layer(posting({}))("without notices turned on", (it) => {
  it.effect("nothing goes out", () =>
    Effect.gen(function* () {
      yield* arrive("quinn", desk)
      yield* arrive("quinn", phone)

      assert.deepStrictEqual(yield* mailsTo("quinn"), [])
    }),
  )

  it.effect("a test mail still does, and says why when it does not", () =>
    Effect.gen(function* () {
      const notices = yield* Notices
      const users = yield* Users
      const works = yield* users.create(profile("works"))
      const fails = yield* users.create(profile("refused"))
      const { email: _, ...bare } = profile("bare")
      const addressless = yield* users.create(bare)
      yield* notices.test(works)
      const failed = yield* Effect.flip(notices.test(fails))
      const missing = yield* Effect.flip(notices.test(addressless))

      assert.strictEqual((yield* mailsTo("works")).length, 1)
      assert.include(failed.reason, "no such person")
      assert.include(missing.reason, "no address")
    }),
  )
})

layer(Product.layer)("without mail", (it) => {
  it.effect("a test mail is refused, and signing in is not", () =>
    Effect.gen(function* () {
      const notices = yield* Notices
      const user = yield* arrive("rosa", desk)
      yield* arrive("rosa", phone)
      const failed = yield* Effect.flip(notices.test(user))

      assert.include(failed.reason, "not set up")
    }),
  )
})
