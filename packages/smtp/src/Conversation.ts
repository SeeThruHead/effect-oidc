import { Effect, Option, Predicate, Ref, Schema, type Scope } from "effect"
import { Socket } from "effect/socket"

const LONGEST_REPLY = 16_384

const REPLY_LINE = /^(\d{3})([ -])?(.*)$/

export class SmtpRefused extends Schema.TaggedError<
  SmtpRefused,
  { readonly brand: unique symbol }
>()("SmtpRefused", { step: Schema.String, code: Schema.Int, text: Schema.String }) {
  override get message() {
    return `the mail server answered ${this.step} with ${this.code}: ${this.text}`
  }

  get isPermanent(): boolean {
    return this.code >= 500
  }
}

export class SmtpBroken extends Schema.TaggedError<SmtpBroken, { readonly brand: unique symbol }>()(
  "SmtpBroken",
  { step: Schema.String, cause: Schema.Defect() },
) {
  override get message() {
    return `the mail server could not be used at ${this.step}: ${String(this.cause)}`
  }
}

export type SmtpError = SmtpBroken | SmtpRefused

export type Reply = { readonly code: number; readonly lines: ReadonlyArray<string> }

type Parsed = { readonly reply: Reply; readonly rest: string }

const parsed = (text: string, lines: ReadonlyArray<string> = []): Option.Option<Parsed> => {
  const end = text.indexOf("\r\n")
  if (end < 0) return Option.none()

  const [, code = "0", separator = " ", words = ""] = REPLY_LINE.exec(text.slice(0, end)) ?? []
  const rest = text.slice(end + 2)
  const read = [...lines, words]
  if (separator === "-") return parsed(rest, read)

  return Option.some({ reply: { code: Number(code), lines: read }, rest })
}

export type Conversation = {
  readonly expect: (step: string, code: number) => Effect.Effect<Reply, SmtpError>
  readonly say: (step: string, line: string, code: number) => Effect.Effect<Reply, SmtpError>
  readonly secure: (options: Socket.TlsUpgradeOptions) => Effect.Effect<void, SmtpBroken>
}

const broken =
  (step: string) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.mapError(effect, (cause) => new SmtpBroken({ step, cause }))

export const open = (socket: Socket.Socket): Effect.Effect<Conversation, SmtpBroken, Scope.Scope> =>
  Effect.gen(function* () {
    const reader = yield* socket.reader
    const writer = yield* socket.writer
    const decoder = new TextDecoder("latin1")
    const buffer = yield* Ref.make("")

    const textOf = (chunk: Uint8Array | string): string =>
      Predicate.isString(chunk) ? chunk : decoder.decode(chunk)

    const pull = Effect.gen(function* () {
      const chunks = yield* reader.pull
      yield* Ref.update(buffer, (held) => held + chunks.map(textOf).join(""))
    })

    const next: Effect.Effect<Reply, Socket.SocketError | SmtpBroken> = Effect.gen(function* () {
      const held = yield* Ref.get(buffer)
      const found = parsed(held)
      if (Option.isSome(found)) {
        yield* Ref.set(buffer, found.value.rest)

        return found.value.reply
      }
      if (held.length > LONGEST_REPLY)
        return yield* new SmtpBroken({ step: "a reply", cause: "it is too long" })
      yield* pull

      return yield* next
    })

    const expect = Effect.fnUntraced(function* (step: string, code: number) {
      const reply = yield* broken(step)(next)
      if (reply.code !== code)
        return yield* new SmtpRefused({ step, code: reply.code, text: reply.lines.join(" ") })

      return reply
    })

    const say = Effect.fnUntraced(function* (step: string, line: string, code: number) {
      yield* broken(step)(writer.write(`${line}\r\n`))

      return yield* expect(step, code)
    })

    const secure = Effect.fnUntraced(function* (options: Socket.TlsUpgradeOptions) {
      const early = yield* Ref.get(buffer)
      if (early !== "")
        return yield* new SmtpBroken({ step: "TLS", cause: "it spoke before TLS began" })

      yield* broken("TLS")(reader.upgrade(options))
    })

    return { expect, say, secure }
  }).pipe(broken("connecting"))
