import { Effect, Option, Predicate, Ref, Schema, type Scope } from "effect"
import { Socket } from "effect/socket"
import * as Ber from "@effect-oidc/ber/Ber"

const SUCCESS = 0

export class LdapRefused extends Schema.TaggedError<
  LdapRefused,
  { readonly brand: unique symbol }
>()("LdapRefused", { step: Schema.String, code: Schema.Int, text: Schema.String }) {
  override get message() {
    return `the directory answered ${this.step} with ${this.code}: ${this.text}`
  }
}

export class LdapBroken extends Schema.TaggedError<LdapBroken, { readonly brand: unique symbol }>()(
  "LdapBroken",
  { step: Schema.String, cause: Schema.Defect() },
) {
  override get message() {
    return `the directory could not be used at ${this.step}: ${String(this.cause)}`
  }
}

export type LdapError = LdapBroken | LdapRefused

export type Message = {
  readonly operation: Ber.Element
  readonly controls: ReadonlyArray<Ber.Element>
}

export type Connection = {
  readonly send: (
    step: string,
    operation: Uint8Array,
    controls?: Uint8Array,
  ) => Effect.Effect<number, LdapBroken>
  readonly receive: (step: string, id: number) => Effect.Effect<Message, LdapBroken>
  readonly secure: (options: Socket.TlsUpgradeOptions) => Effect.Effect<void, LdapBroken>
}

const broken =
  (step: string) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.mapError(effect, (cause) => new LdapBroken({ step, cause }))

const bytesOf = (chunk: Uint8Array | string): Uint8Array =>
  Predicate.isString(chunk) ? new TextEncoder().encode(chunk) : chunk

const messageFrom = Effect.fnUntraced(function* (element: Ber.Element) {
  const content = yield* Ber.expect(element, Ber.tags.sequence)
  const [id, operation, ...rest] = yield* Ber.readAll(content)
  const number = yield* Ber.expect(id, Ber.tags.integer)
  if (operation === undefined) return yield* new Ber.BerInvalid({ reason: "an empty message" })
  const controls = rest.flatMap(({ content: each }) => [each])

  return {
    id: Ber.numberIn(number),
    operation,
    controls: yield* Ber.readAll(Ber.join(controls)),
  }
})

export const resultOf = Effect.fnUntraced(function* (step: string, operation: Ber.Element) {
  const [code, , text] = yield* broken(step)(Ber.readAll(operation.content))
  const content = yield* broken(step)(Ber.expect(code, Ber.tags.enumerated))
  const number = Ber.numberIn(content)
  if (number === SUCCESS) return

  return yield* new LdapRefused({
    step,
    code: number,
    text: Ber.textIn(Ber.contentOf(text)),
  })
})

export const open = (socket: Socket.Socket): Effect.Effect<Connection, LdapBroken, Scope.Scope> =>
  Effect.gen(function* () {
    const reader = yield* socket.reader
    const writer = yield* socket.writer
    const buffer = yield* Ref.make(new Uint8Array())
    const lastId = yield* Ref.make(0)

    const pull = Effect.gen(function* () {
      const chunks = yield* reader.pull
      yield* Ref.update(buffer, (held) => new Uint8Array(Ber.join([held, ...chunks.map(bytesOf)])))
    })

    const next: Effect.Effect<Ber.Element, Ber.BerInvalid | Socket.SocketError> = Effect.gen(
      function* () {
        const held = yield* Ref.get(buffer)
        const first = yield* Ber.readFirst(held)
        if (Option.isSome(first)) {
          yield* Ref.set(buffer, new Uint8Array(first.value.rest))

          return first.value.element
        }
        yield* pull

        return yield* next
      },
    )

    const send = Effect.fnUntraced(function* (
      step: string,
      operation: Uint8Array,
      controls: Uint8Array = new Uint8Array(),
    ) {
      const id = yield* Ref.updateAndGet(lastId, (last) => last + 1)
      yield* broken(step)(writer.write(Ber.sequence(Ber.integer(id), operation, controls)))

      return id
    })

    const receive = Effect.fnUntraced(function* (step: string, id: number) {
      const message = yield* broken(step)(Effect.flatMap(next, messageFrom))
      if (message.id !== id)
        return yield* new LdapBroken({ step, cause: "it answered something else" })

      return message
    })

    const secure = Effect.fnUntraced(function* (options: Socket.TlsUpgradeOptions) {
      const early = yield* Ref.get(buffer)
      if (early.length > 0)
        return yield* new LdapBroken({ step: "TLS", cause: "it spoke before TLS began" })

      yield* broken("TLS")(reader.upgrade(options))
    })

    return { send, receive, secure }
  }).pipe(broken("connecting"))
