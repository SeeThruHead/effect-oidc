import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { SmtpBroken, SmtpRefused, type SmtpError } from "@effect-oidc/smtp/Conversation"
import { HeaderText, MailAddress, type Mail } from "@effect-oidc/smtp/Mail"
import { Mailer, Security } from "@effect-oidc/smtp/Mailer"
import { BunServices } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { ConfigProvider, Context, Effect, FileSystem, Layer, Option, Ref } from "effect"
import { TestClock } from "effect/testing"
import { readMailSettings } from "../src/app/MailSettings.ts"
import { AuditLog } from "../src/audit/AuditLog.ts"
import { LinkToken, OneTimeLinks } from "../src/links/OneTimeLinks.ts"
import { isAlike, medianOf } from "./Timing.ts"
import { Email } from "../src/users/User.ts"
import { LinkMail } from "../src/mail/LinkMail.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const from = { name: HeaderText.make("ID"), address: MailAddress.make("id@example.com") }

class Postbox extends Context.Service<
  Postbox,
  {
    readonly sent: Ref.Ref<ReadonlyArray<Mail>>
    readonly failure: Ref.Ref<Option.Option<SmtpError>>
  }
>()("@effect-oidc/product/test/Postbox") {
  static readonly layer = Layer.effect(
    Postbox,
    Effect.all({
      sent: Ref.make<ReadonlyArray<Mail>>([]),
      failure: Ref.make(Option.none<SmtpError>()),
    }),
  )
}

const FakeMailer = Layer.effect(
  Mailer,
  Effect.map(Postbox, ({ failure, sent }) =>
    Mailer.of({
      send: Effect.fnUntraced(function* (mail) {
        const failing = yield* Ref.get(failure)
        if (Option.isSome(failing)) return yield* failing.value

        yield* Ref.update(sent, (all) => [...all, mail])
      }),
    }),
  ),
)

const Posting = LinkMail.layer(from).pipe(
  Layer.provide(FakeMailer),
  Layer.provide(Secrets.layer),
  Layer.provideMerge(Postbox.layer),
  Layer.provideMerge(Product.layer),
)

const settle = TestClock.withLive(Effect.sleep("30 millis"))

const passMinutes = (minutes: number) =>
  Effect.andThen(TestClock.adjust(`${minutes} minutes`), settle)

const mailsTo = Effect.fnUntraced(function* (address: string) {
  const { sent } = yield* Postbox
  const all = yield* Ref.get(sent)

  return all.filter(({ to }) => to === address)
})

const tokenIn = (mail: Mail | undefined): LinkToken =>
  LinkToken.make(/\/link\/([\w-]{43})\r\n/.exec(mail?.text ?? "")?.[1] ?? "")

layer(Posting)("link mail", (it) => {
  it.effect("carries a link that signs the person in once, and is in the audit log", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const linkMail = yield* LinkMail
      const links = yield* OneTimeLinks
      const users = yield* Users
      const ada = yield* users.create(profile("mail-ada"))
      yield* linkMail.request({ account: ada.id, purpose: "invite" })
      yield* settle
      const [mail] = yield* mailsTo("mail-ada@example.com")
      const used = yield* links.use(tokenIn(mail))
      const events = yield* audit.ofAccount(ada.id)

      assert.include(mail?.text, "two days")
      assert.include(used, { account: ada.id, purpose: "invite" })
      assert.deepStrictEqual(
        events.map(({ event }) => event._tag),
        ["LinkMade"],
      )
    }),
  )

  it.effect("goes out at most once a minute for each person", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const users = yield* Users
      const bob = yield* users.create(profile("mail-bob"))
      const ask = linkMail.request({ account: bob.id, purpose: "sign-in" })
      yield* ask
      yield* ask
      yield* settle
      const early = yield* mailsTo("mail-bob@example.com")
      yield* passMinutes(1)
      yield* ask
      yield* settle
      const later = yield* mailsTo("mail-bob@example.com")

      assert.deepStrictEqual([early.length, later.length], [1, 2])
      assert.include(early[0]?.text, "15 minutes")
    }),
  )

  it.effect("goes to nobody who is disabled, gone or without an address", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const users = yield* Users
      const { sent } = yield* Postbox
      const before = yield* Ref.get(sent)
      const { email: _, ...bare } = profile("mail-bare")
      const addressless = yield* users.create(bare)
      const disabled = yield* users.create(profile("mail-off", { disabled: true }))
      yield* Effect.forEach([addressless.id, disabled.id, AccountId.make("gone")], (account) =>
        linkMail.request({ account, purpose: "sign-in" }),
      )
      yield* settle
      const after = yield* Ref.get(sent)

      assert.strictEqual(after.length, before.length)
    }),
  )

  it.effect("to sign in goes only to an address that is verified", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const users = yield* Users
      const unsure = yield* users.create(profile("mail-unsure", { emailVerified: false }))
      yield* linkMail.request({ account: unsure.id, purpose: "sign-in" })
      yield* linkMail.requestFor(Email.make("mail-unsure@example.com"))
      yield* settle

      assert.deepStrictEqual(yield* mailsTo("mail-unsure@example.com"), [])
    }),
  )

  it.effect("as an invite verifies the address it went to, once it is opened", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const links = yield* OneTimeLinks
      const users = yield* Users
      const eve = yield* users.create(profile("mail-eve", { emailVerified: false }))
      yield* linkMail.request({ account: eve.id, purpose: "invite" })
      yield* linkMail.request({ account: eve.id, purpose: "sign-in" })
      yield* settle
      const [invite] = yield* mailsTo("mail-eve@example.com")
      yield* links.use(tokenIn(invite))
      const opened = yield* users.find(eve.id)
      yield* passMinutes(1)
      yield* linkMail.request({ account: eve.id, purpose: "sign-in" })
      yield* settle

      assert.isTrue(Option.getOrThrow(opened).emailVerified)
      assert.lengthOf(yield* mailsTo("mail-eve@example.com"), 2)
    }),
  )

  it.effect("as an invite verifies nothing when the address changed after it went", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const links = yield* OneTimeLinks
      const users = yield* Users
      const fay = yield* users.create(profile("mail-fay", { emailVerified: false }))
      yield* linkMail.request({ account: fay.id, purpose: "invite" })
      yield* settle
      const [invite] = yield* mailsTo("mail-fay@example.com")
      const { createdAt: _, id, ...kept } = fay
      yield* users.update(id, { ...kept, email: Email.make("fay-new@example.com") })
      yield* links.use(tokenIn(invite))
      const opened = yield* users.find(id)

      assert.isFalse(Option.getOrThrow(opened).emailVerified)
    }),
  )

  it.effect("is tried again after a passing failure, and not after a refusal", () =>
    Effect.gen(function* () {
      const linkMail = yield* LinkMail
      const users = yield* Users
      const { failure } = yield* Postbox
      const cat = yield* users.create(profile("mail-cat"))
      const dan = yield* users.create(profile("mail-dan"))
      yield* Ref.set(failure, Option.some(new SmtpBroken({ step: "connecting", cause: "down" })))
      yield* linkMail.request({ account: cat.id, purpose: "invite" })
      yield* settle
      yield* Ref.set(
        failure,
        Option.some(new SmtpRefused({ step: "RCPT", code: 550, text: "no such person" })),
      )
      yield* linkMail.request({ account: dan.id, purpose: "invite" })
      yield* settle
      yield* Ref.set(failure, Option.none())
      yield* passMinutes(5)
      const toCat = yield* mailsTo("mail-cat@example.com")
      const toDan = yield* mailsTo("mail-dan@example.com")

      assert.deepStrictEqual([toCat.length, toDan.length], [1, 0])
    }),
  )
})

const settingsFrom = Effect.fnUntraced(function* (values: Readonly<Record<string, string>>) {
  const files = yield* FileSystem.FileSystem
  const directory = yield* files.makeTempDirectoryScoped()
  yield* files.writeFileString(`${directory}/password`, "p4ss\n")
  const given =
    values["OIDC_SMTP_USER"] === undefined
      ? {}
      : { OIDC_SMTP_PASSWORD_FILE: `${directory}/password` }

  return yield* readMailSettings(HeaderText.make("Test ID")).pipe(
    Effect.provide(ConfigProvider.layer(ConfigProvider.fromUnknown({ ...given, ...values }))),
  )
})

const base = { OIDC_SMTP_HOST: "mail.example", OIDC_MAIL_FROM: "id@example.com" }

layer(Posting, { excludeTestServices: true })("asking for a link", (it) => {
  it.effect("takes about as long for somebody as for nobody", () =>
    Effect.gen(function* () {
      const links = yield* LinkMail
      const users = yield* Users
      yield* users.create(profile("mailed"))
      const ask = (address: string) => () => links.requestFor(Email.make(address))
      const known = yield* medianOf(ask("mailed@example.com"))
      const unknown = yield* medianOf(ask("nobody@example.com"))

      yield* Effect.logInfo(`link: ${known} ms known, ${unknown} ms unknown`)
      assert.isTrue(isAlike(known, unknown), `${known} ms and ${unknown} ms`)
    }),
  )
})

layer(BunServices.layer)("mail settings", (it) => {
  describe("say", () => {
    it.effect.each([
      [{}, undefined],
      [base, Security.cases.StartTls.make({ servername: "mail.example" })],
      [
        { ...base, OIDC_SMTP_SECURITY: "implicit" },
        Security.cases.Implicit.make({ servername: "mail.example" }),
      ],
      [{ ...base, OIDC_SMTP_SECURITY: "none" }, Security.cases.Plain.make({})],
    ] as const)(
      "how to reach the server: %o",
      Effect.fnUntraced(function* ([values, security]) {
        const read = yield* settingsFrom(values)

        assert.deepStrictEqual(Option.getOrUndefined(read)?.security, security)
      }),
    )

    it.effect("that a password needs TLS", () =>
      Effect.gen(function* () {
        const secured = yield* settingsFrom({ ...base, OIDC_SMTP_USER: "id" })
        const refused = yield* Effect.flip(
          settingsFrom({ ...base, OIDC_SMTP_USER: "id", OIDC_SMTP_SECURITY: "none" }),
        )

        assert.include(Option.getOrThrow(secured), { host: "mail.example", port: 587 })
        assert.strictEqual(refused._tag, "SettingsInvalid")
      }),
    )

    it.effect("a missing sender, rather than guess one", () =>
      Effect.gen(function* () {
        const refused = yield* Effect.flip(settingsFrom({ OIDC_SMTP_HOST: "mail.example" }))

        assert.strictEqual(refused._tag, "ConfigError")
      }),
    )
  })
})
