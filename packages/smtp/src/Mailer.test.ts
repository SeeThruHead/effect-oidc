import { HeaderText, Mail, MailAddress, render } from "./Mail.ts"
import { SmtpRefused } from "./Conversation.ts"
import { Mailer, Security, mailDate } from "./Mailer.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it } from "@effect/vitest"
import { DateTime, Effect, Fiber, Layer, Redacted, Ref, Result, Schema } from "effect"
import { Base64 } from "effect/encoding"
import { TestClock } from "effect/testing"
import { MailServer, type Answers } from "./testing/MailServer.ts"

const mail = Mail.make({
  from: { name: HeaderText.make("Zoë's ID"), address: MailAddress.make("id@example.com") },
  to: MailAddress.make("ada@example.com"),
  subject: HeaderText.make("Your sign-in link"),
  text: "Héllo\n.\n" + "x".repeat(200),
})

const login = { user: "id", password: Redacted.make("p4ss") }

const startTls = Security.cases.StartTls.make({ servername: "mail.example", login })

const sending = (options: {
  readonly security?: Security
  readonly answers?: Answers
  readonly asBytes?: boolean
}) =>
  Effect.gen(function* () {
    const mailer = yield* Mailer
    const server = yield* MailServer
    const exit = yield* Effect.result(mailer.send(mail))
    const heard = yield* Ref.get(server.heard)
    const secured = yield* Ref.get(server.secured)

    return { exit, heard, secured }
  }).pipe(
    Effect.provide(
      Mailer.layer({ greeting: "id.example", security: options.security ?? startTls }).pipe(
        Layer.provideMerge(MailServer.layer(options.answers, options.asBytes)),
        Layer.provide(BunCrypto.layer),
      ),
    ),
  )

const verbs = (heard: ReadonlyArray<string>): ReadonlyArray<string> =>
  heard.map((line) => line.split(/[ \r:]/)[0] ?? "")

const decodeText = Schema.decodeEffect(Schema.StringFromBase64)

describe("sending mail", () => {
  it.effect("secures the connection before it signs in, and checks the server's name", () =>
    Effect.gen(function* () {
      const { exit, heard, secured } = yield* sending({})

      assert.strictEqual(exit._tag, "Success")
      assert.deepStrictEqual(verbs(heard), [
        "EHLO",
        "STARTTLS",
        "EHLO",
        "AUTH",
        "MAIL",
        "RCPT",
        "DATA",
        "Date",
        "QUIT",
      ])
      assert.deepStrictEqual(secured, [{ servername: "mail.example", rejectUnauthorized: true }])
      assert.include(heard[3], Base64.encode(new TextEncoder().encode("\0id\0p4ss")))
      assert.strictEqual(heard[4], "MAIL FROM:<id@example.com>\r\n")
      assert.strictEqual(heard[5], "RCPT TO:<ada@example.com>\r\n")
      assert.match(heard[7] ?? "", /\r\n\.\r\n$/)
    }),
  )

  it.effect("can be secure from the first byte, and reads replies sent as bytes", () =>
    Effect.gen(function* () {
      const { exit, heard, secured } = yield* sending({
        security: Security.cases.Implicit.make({ servername: "mail.example" }),
        asBytes: true,
      })

      assert.strictEqual(exit._tag, "Success")
      assert.deepStrictEqual(verbs(heard).slice(0, 2), ["EHLO", "MAIL"])
      assert.strictEqual(secured.length, 1)
    }),
  )

  it.effect("takes a reply that is a number alone", () =>
    Effect.gen(function* () {
      const { exit } = yield* sending({ answers: { "": "220\r\n" } })

      assert.strictEqual(exit._tag, "Success")
    }),
  )

  it.effect("without security never signs in", () =>
    Effect.gen(function* () {
      const { exit, heard, secured } = yield* sending({ security: Security.cases.Plain.make({}) })

      assert.strictEqual(exit._tag, "Success")
      assert.notInclude(verbs(heard), "AUTH")
      assert.strictEqual(secured.length, 0)
    }),
  )

  it.effect.each([
    [{ EHLO: "250 mail.example\r\n" }, "SmtpBroken", "STARTTLS", ["EHLO"]],
    [{ STARTTLS: "220 go\r\n250 sneaked in\r\n" }, "SmtpBroken", "TLS", ["EHLO", "STARTTLS"]],
    [{ STARTTLS: "454 no\r\n" }, "SmtpRefused", "STARTTLS", ["EHLO", "STARTTLS"]],
    [{ "": "554 go away\r\n" }, "SmtpRefused", "the greeting", []],
    [{ "": "nonsense\r\n" }, "SmtpRefused", "the greeting", []],
    [{ "": "x220 hello\r\n" }, "SmtpRefused", "the greeting", []],
    [{ "": "x".repeat(20_000) }, "SmtpBroken", "the greeting", []],
  ] as const)(
    "stops, and gives no password away, at %o",
    Effect.fnUntraced(function* ([answers, tag, step, said]) {
      const { exit, heard } = yield* sending({ answers })
      if (Result.isSuccess(exit)) return assert.fail("it should have stopped")

      assert.strictEqual(exit.failure._tag, tag)
      assert.include(exit.failure, { step })
      assert.include(exit.failure.message, step)
      assert.deepStrictEqual(verbs(heard), said)
    }),
  )

  it.effect("says whether a refusal is for good", () =>
    Effect.gen(function* () {
      const forGood = yield* sending({ answers: { RCPT: "500 no such person\r\n" } })
      const forNow = yield* sending({ answers: { RCPT: "451 try later\r\n" } })
      const refusals = [forGood, forNow].flatMap(({ exit }) =>
        Result.isFailure(exit) ? [exit.failure] : [],
      )

      assert.deepStrictEqual(
        refusals.map((error) => Schema.is(SmtpRefused)(error) && error.isPermanent),
        [true, false],
      )
    }),
  )

  it.effect("counts the mail as sent once it is accepted, whatever happens at goodbye", () =>
    Effect.gen(function* () {
      const { exit } = yield* sending({ answers: { QUIT: "500 what\r\n" } })

      assert.strictEqual(exit._tag, "Success")
    }),
  )

  it.effect("gives up on a server that says nothing", () =>
    Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(sending({ answers: { EHLO: "" } }))
      yield* TestClock.adjust("30 seconds")
      const { exit } = yield* Fiber.join(fiber)
      if (Result.isSuccess(exit)) return assert.fail("it should have given up")

      assert.strictEqual(exit.failure._tag, "SmtpBroken")
      assert.include(exit.failure, { step: "sending" })
    }),
  )
})

describe("a message", () => {
  const stamp = { id: "1", date: mailDate(DateTime.makeUnsafe("2026-11-30T05:06:07Z")) }

  it("carries its date, names in any script, and lines short enough to send", () => {
    const text = render(mail, stamp)

    assert.include(text, "Date: Mon, 30 Nov 2026 05:06:07 +0000\r\n")
    assert.include(text, "Message-ID: <1@example.com>\r\n")
    assert.include(text, `From: =?utf-8?B?${Base64.encode("Zoë's ID")}?= <id@example.com>\r\n`)
    assert.isTrue(text.split("\r\n").every((line) => line.length <= 78))
  })

  it.effect("keeps its text whole", () =>
    Effect.gen(function* () {
      const [, body = ""] = render(mail, stamp).split("\r\n\r\n")
      const text = yield* decodeText(body.replaceAll("\r\n", ""))

      assert.strictEqual(text, mail.text)
    }),
  )

  it("may be empty, and folds a long subject without cutting a character", () => {
    const subject = HeaderText.make("é".repeat(60))
    const text = render({ ...mail, subject, text: "" }, stamp)
    const folded = text.split("Subject: ")[1]?.split("\r\nAuto")[0] ?? ""
    const words = folded.split("\r\n ").map((word) => word.slice(10, -2))

    assert.strictEqual(words.length, 3)
    assert.strictEqual(
      words.map((word) => new TextDecoder().decode(Uint8Array.fromBase64(word))).join(""),
      subject,
    )
    assert.isTrue(text.endsWith("\r\n\r\n\r\n"))
  })

  it.each([
    [MailAddress, "ada@example.com", true],
    [MailAddress, "ada@example.com\r\nRCPT TO:<eve@x.y>", false],
    [MailAddress, "ada>@example.com", false],
    [MailAddress, "eve@x.y>\r\nRCPT TO:<ada@example.com", false],
    [MailAddress, "ada@localhost", true],
    [MailAddress, "ada@mail.example.com", true],
    [MailAddress, "ada", false],
    [HeaderText, "Hello, Zoë", true],
    [HeaderText, "Hello\r\nBcc: eve@x.y", false],
  ] as const)("takes no line breaks from outside: %s %j is %s", (schema, value, isTaken) => {
    assert.strictEqual(Schema.is(schema)(value), isTaken)
  })
})
