import { Array, Context, Effect, Layer, Queue, Ref } from "effect"
import { Socket } from "effect/socket"

export type Answers = Readonly<Record<string, string>>

export const usual: Answers = {
  "": "220 mail.example ready\r\n",
  EHLO: "250-mail.example\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n",
  STARTTLS: "220 go ahead\r\n",
  AUTH: "235 welcome\r\n",
  MAIL: "250 ok\r\n",
  RCPT: "250 ok\r\n",
  DATA: "354 go on\r\n",
  MESSAGE: "250 queued\r\n",
  QUIT: "221 bye\r\n",
}

const SILENT = ""

const verbOf = (text: string): string => {
  const verb = text.split(/[ \r]/)[0] ?? ""

  return verb in usual ? verb : "MESSAGE"
}

const encoded = (text: string, asBytes: boolean): Uint8Array | string =>
  asBytes ? new TextEncoder().encode(text) : text

export class MailServer extends Context.Service<
  MailServer,
  {
    readonly heard: Ref.Ref<ReadonlyArray<string>>
    readonly secured: Ref.Ref<ReadonlyArray<Socket.TlsUpgradeOptions>>
  }
>()("@effect-oidc/end-to-end/MailServer") {
  static readonly layer = (changes: Answers = {}, asBytes = false) =>
    Layer.effectContext(
      Effect.gen(function* () {
        const answers: Answers = { ...usual, ...changes }
        const heard = yield* Ref.make<ReadonlyArray<string>>([])
        const secured = yield* Ref.make<ReadonlyArray<Socket.TlsUpgradeOptions>>([])
        const spoken = yield* Queue.unbounded<string>()

        const speak = (verb: string) => {
          const answer = answers[verb] ?? SILENT

          return answer === SILENT ? Effect.void : Queue.offer(spoken, answer)
        }

        const listen = Effect.fnUntraced(function* (
          chunk: Uint8Array | Socket.CloseEvent | string,
        ) {
          const text = String(chunk)
          yield* Ref.update(heard, Array.append(text))
          yield* speak(verbOf(text))
        })

        const reader = Effect.gen(function* () {
          yield* speak("")

          return {
            pull: Effect.map(Queue.take(spoken), (text) => Array.of(encoded(text, asBytes))),
            upgrade: (options: Socket.TlsUpgradeOptions = {}) =>
              Ref.update(secured, Array.append(options)),
          }
        })

        const writer = Effect.succeed({
          write: listen,
          writeAll: (chunks: ReadonlyArray<Uint8Array | string>) =>
            Effect.forEach(chunks, listen, { discard: true }),
        })

        return Context.make(MailServer, MailServer.of({ heard, secured })).pipe(
          Context.add(Socket.Socket, Socket.make({ reader, writer })),
        )
      }),
    )
}
