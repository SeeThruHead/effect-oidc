import * as Ber from "@effect-oidc/ber/Ber"
import { BindPassword, Directory, Security } from "./Directory.ts"
import * as Filter from "./Filter.ts"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Option, Redacted, Ref, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import * as Server from "./testing/DirectoryServer.ts"

const { entry, message, paged, result, usual } = Server

const search = {
  base: "dc=example",
  filter: Filter.FilterText.make("(uid=*)"),
  attributes: ["uid"],
}

const startTls = Security.cases.StartTls.make({ servername: "ldap.example" })

const searching = (answer: Server.Answer, security: Security = Security.cases.Plain.make({})) =>
  Effect.gen(function* () {
    const directory = yield* Directory
    const server = yield* Server.DirectoryServer
    const found = yield* Effect.result(directory.search([search]))
    const heard = yield* Ref.get(server.heard)
    const secured = yield* Ref.get(server.secured)

    return {
      found,
      heard: heard.map(({ tag }) => tag),
      cookies: heard.map(({ cookie }) => cookie),
      secured,
    }
  }).pipe(
    Effect.provide(
      Directory.layer({ security, dn: "cn=sync", password: Redacted.make("p4ss") }).pipe(
        Layer.provideMerge(Server.DirectoryServer.layer(answer)),
      ),
    ),
  )

const answering =
  (
    tag: number,
    replies: (heard: Server.Heard) => ReadonlyArray<Uint8Array | string>,
  ): Server.Answer =>
  (heard) =>
    heard.tag === tag ? replies(heard) : usual(heard)

const SEARCH = 0x63

const BIND = 0x60

const textsOf = (values: ReadonlyArray<Uint8Array> | undefined) => (values ?? []).map(Ber.textIn)

describe("searching a directory", () => {
  it.effect("signs in first, reads every page, and leaves", () =>
    Effect.gen(function* () {
      const pages = answering(SEARCH, ({ cookie, id }) =>
        cookie === ""
          ? [
              message(id, entry("uid=ada", { UID: ["ada"], mail: ["a@x", "b@x"] })),
              message(id, Ber.element(0x73, Ber.text("ldap://elsewhere"))),
              message(id, result(0x65), paged("more")),
            ]
          : [message(id, entry("uid=bob", { uid: ["bob"] })), message(id, result(0x65), paged(""))],
      )
      const { cookies, found, heard } = yield* searching(pages)
      if (Result.isFailure(found)) return assert.fail(found.failure.message)
      const [entries = []] = found.success

      assert.deepStrictEqual(heard, [BIND, SEARCH, SEARCH, 0x42])
      assert.deepStrictEqual(cookies, ["", "", "more", ""])
      assert.deepStrictEqual(
        entries.map(({ dn }) => dn),
        ["uid=ada", "uid=bob"],
      )
      assert.deepStrictEqual(textsOf(entries[0]?.values["uid"]), ["ada"])
      assert.deepStrictEqual(textsOf(entries[0]?.values["mail"]), ["a@x", "b@x"])
    }),
  )

  it.effect("puts together an answer that arrives in pieces", () =>
    Effect.gen(function* () {
      const pieces = answering(SEARCH, ({ id }) => {
        const whole = Ber.join([
          message(id, entry("uid=ada", { description: ["x".repeat(300)] })),
          message(id, result(0x65)),
        ])

        return Array.from(whole).map((byte) => Uint8Array.from([byte]))
      })
      const { found } = yield* searching(pieces)
      if (Result.isFailure(found)) return assert.fail(found.failure.message)

      assert.deepStrictEqual(
        found.success.map((entries) => entries.map(({ dn }) => dn)),
        [["uid=ada"]],
      )
    }),
  )

  it.effect("protects the connection before it signs in, and checks the name", () =>
    Effect.gen(function* () {
      const upgraded = yield* searching(usual, startTls)
      const implicit = yield* searching(
        usual,
        Security.cases.Implicit.make({ servername: "ldap.example" }),
      )
      const plain = yield* searching(usual)
      const checked = [{ servername: "ldap.example", rejectUnauthorized: true }]

      assert.deepStrictEqual(upgraded.heard, [0x77, BIND, SEARCH, 0x42])
      assert.deepStrictEqual(implicit.heard, [BIND, SEARCH, 0x42])
      assert.deepStrictEqual(
        [upgraded.secured, implicit.secured, plain.secured],
        [checked, checked, []],
      )
    }),
  )

  it.effect.each([
    [
      0x77,
      ({ id }: Server.Heard) => [message(id, result(0x78, 2, "no TLS"))],
      "LdapRefused",
      [0x77],
    ],
    [
      0x77,
      ({ id }: Server.Heard) => [Ber.join([message(id, result(0x78)), message(9, result(0x61))])],
      "LdapBroken",
      [0x77],
    ],
    [BIND, ({ id }: Server.Heard) => [message(id, result(0x61, 49))], "LdapRefused", [0x77, BIND]],
    [BIND, ({ id }: Server.Heard) => [message(id, result(0x65))], "LdapBroken", [0x77, BIND]],
    [BIND, ({ id }: Server.Heard) => [message(id + 1, result(0x61))], "LdapBroken", [0x77, BIND]],
    [BIND, ({ id }: Server.Heard) => [message(id)], "LdapBroken", [0x77, BIND]],
    [BIND, ({ id }: Server.Heard) => [message(id, Ber.element(0x61))], "LdapBroken", [0x77, BIND]],
    [BIND, () => ["nonsense ".repeat(20)], "LdapBroken", [0x77, BIND]],
  ] as const)(
    "stops at %s answered wrongly, case %#",
    Effect.fnUntraced(function* ([tag, replies, kind, said]) {
      const { found, heard } = yield* searching(answering(tag, replies), startTls)
      if (Result.isSuccess(found)) return assert.fail("it should have stopped")

      assert.strictEqual(found.failure._tag, kind)
      assert.include(found.failure.message, found.failure.step)
      assert.deepStrictEqual<ReadonlyArray<number>>(heard, said)
    }),
  )

  it.effect.each([
    [({ id }: Server.Heard) => [message(id, result(0x65, 32, "no such object"))], "LdapRefused"],
    [({ id }: Server.Heard) => [message(id, result(0x61))], "LdapBroken"],
    [({ id }: Server.Heard) => [message(id, Ber.element(0x64, Ber.integer(1)))], "LdapBroken"],
    [
      ({ id }: Server.Heard) => [
        message(
          id,
          Ber.element(0x64, Ber.text("uid=x"), Ber.sequence(Ber.sequence(Ber.integer(1)))),
        ),
      ],
      "LdapBroken",
    ],
  ] as const)(
    "gives nothing rather than part of an answer, case %#",
    Effect.fnUntraced(function* ([replies, kind]) {
      const { found } = yield* searching(answering(SEARCH, replies))

      assert.strictEqual(Result.isFailure(found) ? found.failure._tag : undefined, kind)
    }),
  )

  it.effect("is not led on by another control, or an empty one", () =>
    Effect.gen(function* () {
      const other = answering(SEARCH, ({ id }) => [
        message(id, result(0x65), Server.control("1.2.3", "more")),
      ])
      const empty = answering(SEARCH, ({ id }) => [
        message(id, result(0x65), Ber.element(0xa0, Ber.sequence())),
      ])
      const found = yield* Effect.all([searching(other), searching(empty)])

      assert.deepStrictEqual(
        found.map(({ heard }) => heard),
        [
          [BIND, SEARCH, 0x42],
          [BIND, SEARCH, 0x42],
        ],
      )
    }),
  )

  it.effect("gives up on a directory that says nothing", () =>
    Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(searching(() => []))
      yield* TestClock.adjust("60 seconds")
      const { found } = yield* Fiber.join(fiber)

      assert.strictEqual(Result.isFailure(found) ? found.failure._tag : undefined, "LdapBroken")
    }),
  )

  it("never signs in without a password, which a directory would take as anyone", () => {
    assert.isFalse(Schema.is(BindPassword)(Redacted.make("")))
    assert.isTrue(Schema.is(BindPassword)(Redacted.make("p")))
  })
})

const hex = (text: string): string | undefined =>
  Option.getOrUndefined(Option.map(Filter.encode(text), (bytes) => bytes.toHex()))

describe("a filter", () => {
  it.each([
    ["(a=b)", "a306040161040162"],
    ["(a>=b)", "a506040161040162"],
    ["(a<=b)", "a606040161040162"],
    ["(a=*)", "870161"],
    ["(!(a=b))", "a208a306040161040162"],
    ["(&(a=b)(c=*))", "a00ba306040161040162870163"],
    ["(|(a=b)(c=*))", "a10ba306040161040162870163"],
    ["(a=\\2a\\28)", "a30704016104022a28"],
    ["(a=b*c*d)", "a40e040161300980016281016382 0164".replace(" ", "")],
    ["(a=*b*)", "a4080401613003810162"],
    ["(a=é)", "a3070401610402c3a9"],
  ] as const)("%s is encoded as the RFC says", (text, bytes) => {
    assert.strictEqual(hex(text), bytes)
  })

  it.each([
    "",
    "a=b",
    "(a=b",
    "(a=b))",
    "(a=b)(c=d)",
    "()",
    "(&)",
    "(&(a=b)",
    "(!a=b)",
    "(!(a=b)",
    "(a b=c)",
    "(a=\\2)",
    "(a=\\zz*)",
    "(a~=b)",
    "(a=b(c)",
    `${"(&".repeat(30)}(a=b)${")".repeat(30)}`,
    `${"(!".repeat(30)}(a=b)${")".repeat(30)}`,
  ])("%j is refused", (text) => {
    assert.isFalse(Schema.is(Filter.FilterText)(text))
  })
})

describe("BER", () => {
  it.effect.each([0, 127, 128, 255, 256, 70_000])(
    "reads back the number %s, never as negative",
    Effect.fnUntraced(function* (value) {
      const [read] = yield* Ber.readAll(Ber.integer(value))

      assert.strictEqual(Ber.numberIn(Ber.contentOf(read)), value)
      assert.isBelow(read?.content[0] ?? 255, 128)
    }),
  )

  it.effect.each([0, 127, 128, 70_000])(
    "reads back %s bytes",
    Effect.fnUntraced(function* (length) {
      const [read] = yield* Ber.readAll(Ber.octets(new Uint8Array(length)))

      assert.strictEqual(read?.content.length, length)
    }),
  )

  it.effect.each([
    [[0x04, 0x80]],
    [[0x04, 0x85, 1, 1, 1, 1, 1]],
    [[0x04, 0x84, 0xff, 0xff, 0xff, 0xff]],
    [[0x04, 0x05, 1]],
    [[0x04]],
    [[0x04, 0x82, 1]],
  ] as const)(
    "refuses %j",
    Effect.fnUntraced(function* ([bytes]) {
      const error = yield* Effect.flip(Ber.readAll(Uint8Array.from(bytes)))

      assert.strictEqual(error._tag, "BerInvalid")
    }),
  )
})
