import { Context, Duration, Effect, Layer, Option, Redacted, Schema } from "effect"
import { Socket } from "effect/socket"
import * as Ber from "@effect-oidc/ber/Ber"
import {
  LdapBroken,
  open,
  resultOf,
  type Connection,
  type LdapError,
  type Message,
} from "./Connection.ts"
import * as Filter from "./Filter.ts"

const TIMEOUT = Duration.seconds(60)

const PAGE_SIZE = 500

const VERSION = 3

const START_TLS = "1.3.6.1.4.1.1466.20037"

const PAGED = "1.2.840.113556.1.4.319"

const WHOLE_SUBTREE = 2

const NEVER_FOLLOW_ALIASES = 0

const operations = {
  bind: 0x60,
  bound: 0x61,
  unbind: 0x42,
  search: 0x63,
  entry: 0x64,
  done: 0x65,
  reference: 0x73,
  extended: 0x77,
  extendedDone: 0x78,
} as const

const SIMPLE = 0x80

const EXTENDED_NAME = 0x80

export const Security = Schema.TaggedUnion({
  Implicit: { servername: Schema.NonEmptyString },
  StartTls: { servername: Schema.NonEmptyString },
  Plain: {},
})
export type Security = typeof Security.Type

const isPlain = Security.isAnyOf(["Plain"])

const isStartTls = Security.isAnyOf(["StartTls"])

export const BindPassword = Schema.Redacted(Schema.NonEmptyString)
export type BindPassword = typeof BindPassword.Type

export type Options = {
  readonly security: Security
  readonly dn: string
  readonly password: BindPassword
  readonly tls?: Pick<Socket.TlsUpgradeOptions, "ca">
}

export type Search = {
  readonly base: string
  readonly filter: Filter.FilterText
  readonly attributes: ReadonlyArray<string>
}

export type Entry = {
  readonly dn: string
  readonly values: Readonly<Record<string, ReadonlyArray<Uint8Array>>>
}

type Page = { readonly entries: ReadonlyArray<Entry>; readonly cookie: Uint8Array }

const invalid =
  (step: string) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.mapError(effect, (cause) => new LdapBroken({ step, cause }))

const octetsIn = Effect.fnUntraced(function* (element: Ber.Element | undefined) {
  return yield* Ber.expect(element, Ber.tags.octets)
})

const attributeFrom = Effect.fnUntraced(function* (element: Ber.Element) {
  const [name, values] = yield* Ber.readAll(element.content)
  const label = yield* octetsIn(name)
  const set = yield* Ber.expect(values, Ber.tags.set)
  const each = yield* Ber.readAll(set)

  return [
    Ber.textIn(label).toLowerCase(),
    each.map(({ content }) => Uint8Array.from(content)),
  ] as const
})

const entryFrom = Effect.fnUntraced(function* (operation: Ber.Element) {
  const [dn, attributes] = yield* Ber.readAll(operation.content)
  const name = yield* octetsIn(dn)
  const list = yield* Ber.expect(attributes, Ber.tags.sequence)
  const each = yield* Effect.flatMap(Ber.readAll(list), Effect.forEach(attributeFrom))
  const entry: Entry = { dn: Ber.textIn(name), values: Object.fromEntries(each) }

  return entry
})

const pagedControl = (cookie: Uint8Array): Uint8Array => {
  const value = Ber.sequence(Ber.integer(PAGE_SIZE), Ber.octets(cookie))

  return Ber.element(0xa0, Ber.sequence(Ber.text(PAGED), Ber.no, Ber.octets(value)))
}

const cookieIn = Effect.fnUntraced(function* (control: Ber.Element) {
  const parts = yield* Ber.readAll(control.content)
  const [name] = parts
  const value = parts.findLast(({ tag }) => tag === Ber.tags.octets)
  if (Ber.textIn(Ber.contentOf(name)) !== PAGED) return new Uint8Array()

  const [inner] = yield* Ber.readAll(Ber.contentOf(value))
  const [, cookie] = yield* Ber.readAll(Ber.contentOf(inner))

  return Ber.contentOf(cookie)
})

const cookieOf = Effect.fnUntraced(function* ({ controls }: Message) {
  const cookies = yield* Effect.forEach(controls, cookieIn)

  return cookies.find((cookie) => cookie.length > 0) ?? new Uint8Array()
})

const searchFor = ({ attributes, base, filter }: Search): Uint8Array =>
  Ber.element(
    operations.search,
    Ber.text(base),
    Ber.enumerated(WHOLE_SUBTREE),
    Ber.enumerated(NEVER_FOLLOW_ALIASES),
    Ber.integer(0),
    Ber.integer(0),
    Ber.no,
    Option.getOrThrow(Filter.encode(filter)),
    Ber.sequence(...attributes.map((name) => Ber.text(name))),
  )

export class Directory extends Context.Service<
  Directory,
  {
    readonly search: (
      searches: ReadonlyArray<Search>,
    ) => Effect.Effect<ReadonlyArray<ReadonlyArray<Entry>>, LdapError>
  }
>()("@effect-oidc/ldap/Directory") {
  static readonly layer = (options: Options) =>
    Layer.effect(
      Directory,
      Effect.gen(function* () {
        const { dn, password, security, tls = {} } = options
        const socket = yield* Socket.Socket

        const ask = Effect.fnUntraced(function* (
          server: Connection,
          step: string,
          operation: Uint8Array,
          answer: number,
        ) {
          const id = yield* server.send(step, operation)
          const message = yield* server.receive(step, id)
          yield* invalid(step)(Ber.expect(message.operation, answer))
          yield* resultOf(step, message.operation)
        })

        const protect = Effect.fnUntraced(function* (server: Connection) {
          if (isPlain(security)) return
          if (isStartTls(security))
            yield* ask(
              server,
              "STARTTLS",
              Ber.element(operations.extended, Ber.text(START_TLS, EXTENDED_NAME)),
              operations.extendedDone,
            )

          yield* server.secure({
            ...tls,
            servername: security.servername,
            rejectUnauthorized: true,
          })
        })

        const bind = (server: Connection) =>
          ask(
            server,
            "signing in",
            Ber.element(
              operations.bind,
              Ber.integer(VERSION),
              Ber.text(dn),
              Ber.text(Redacted.value(password), SIMPLE),
            ),
            operations.bound,
          )

        const pageFrom = Effect.fnUntraced(function* (
          server: Connection,
          id: number,
          entries: ReadonlyArray<Entry> = [],
        ): Effect.fn.Return<Page, LdapError> {
          const message = yield* server.receive("searching", id)
          const { operation } = message
          if (operation.tag === operations.reference) return yield* pageFrom(server, id, entries)
          if (operation.tag === operations.entry) {
            const entry = yield* invalid("searching")(entryFrom(operation))

            return yield* pageFrom(server, id, [...entries, entry])
          }
          yield* invalid("searching")(Ber.expect(operation, operations.done))
          yield* resultOf("searching", operation)
          const cookie = yield* invalid("searching")(cookieOf(message))

          return { entries, cookie }
        })

        const searchAll = Effect.fnUntraced(function* (
          server: Connection,
          search: Search,
          cookie: Uint8Array = new Uint8Array(),
          found: ReadonlyArray<Entry> = [],
        ): Effect.fn.Return<ReadonlyArray<Entry>, LdapError> {
          const id = yield* server.send("searching", searchFor(search), pagedControl(cookie))
          const page = yield* pageFrom(server, id)
          const all = [...found, ...page.entries]
          if (page.cookie.length === 0) return all

          return yield* searchAll(server, search, page.cookie, all)
        })

        const search = Effect.fn("Directory.search")(
          function* (searches: ReadonlyArray<Search>) {
            const server = yield* open(socket)
            yield* protect(server)
            yield* bind(server)
            const found = yield* Effect.forEach(searches, (each) => searchAll(server, each))
            yield* Effect.ignore(server.send("leaving", Ber.element(operations.unbind)))

            return found
          },
          Effect.scoped,
          Effect.timeout(TIMEOUT),
          Effect.catchTag("TimeoutError", (cause) => new LdapBroken({ step: "searching", cause })),
        )

        return Directory.of({ search })
      }),
    )
}
