import * as Ber from "@effect-oidc/ber/Ber"
import { Array, Context, Effect, Layer, Option, Queue, Ref } from "effect"
import { Socket } from "effect/socket"

export type Heard = { readonly id: number; readonly tag: number; readonly cookie: string }

export type Answer = (heard: Heard) => ReadonlyArray<Uint8Array | string>

const OK = 0

export const message = (id: number, ...parts: ReadonlyArray<Uint8Array>): Uint8Array =>
  Ber.sequence(Ber.integer(id), ...parts)

export const result = (tag: number, code = OK, text = ""): Uint8Array =>
  Ber.element(tag, Ber.enumerated(code), Ber.text(""), Ber.text(text))

export const entry = (
  dn: string,
  values: Readonly<Record<string, ReadonlyArray<string>>>,
): Uint8Array =>
  Ber.element(
    0x64,
    Ber.text(dn),
    Ber.sequence(
      ...Object.entries(values).map(([name, each]) =>
        Ber.sequence(
          Ber.text(name),
          Ber.element(Ber.tags.set, ...each.map((value) => Ber.text(value))),
        ),
      ),
    ),
  )

export const control = (name: string, cookie: string): Uint8Array =>
  Ber.element(
    0xa0,
    Ber.sequence(Ber.text(name), Ber.octets(Ber.sequence(Ber.integer(0), Ber.text(cookie)))),
  )

export const paged = (cookie: string): Uint8Array => control("1.2.840.113556.1.4.319", cookie)

export const usual: Answer = ({ id, tag }) => {
  if (tag === 0x60) return [message(id, result(0x61))]
  if (tag === 0x77) return [message(id, result(0x78))]
  if (tag === 0x63) return [message(id, result(0x65))]

  return []
}

const cookieIn = Effect.fnUntraced(function* (controls: Ber.Element | undefined) {
  const [inner] = yield* Ber.readAll(Ber.contentOf(controls))
  const parts = yield* Ber.readAll(Ber.contentOf(inner))
  const [value] = yield* Ber.readAll(Ber.contentOf(parts.at(-1)))
  const [, cookie] = yield* Ber.readAll(Ber.contentOf(value))

  return Ber.textIn(Ber.contentOf(cookie))
})

const heardIn = Effect.fnUntraced(function* (bytes: Uint8Array) {
  const [whole] = yield* Ber.readAll(bytes)
  const [id, operation, controls] = yield* Ber.readAll(Ber.contentOf(whole))
  const heard: Heard = {
    id: Ber.numberIn(Ber.contentOf(id)),
    tag: operation?.tag ?? 0,
    cookie: yield* cookieIn(controls),
  }

  return heard
}, Effect.orDie)

export class DirectoryServer extends Context.Service<
  DirectoryServer,
  {
    readonly heard: Ref.Ref<ReadonlyArray<Heard>>
    readonly secured: Ref.Ref<ReadonlyArray<Socket.TlsUpgradeOptions>>
  }
>()("@effect-oidc/end-to-end/DirectoryServer") {
  static readonly layer = (answer: Answer = usual) =>
    Layer.effectContext(
      Effect.gen(function* () {
        const heard = yield* Ref.make<ReadonlyArray<Heard>>([])
        const secured = yield* Ref.make<ReadonlyArray<Socket.TlsUpgradeOptions>>([])
        const spoken = yield* Queue.unbounded<Uint8Array | string>()

        const listen = Effect.fnUntraced(function* (
          chunk: Uint8Array | Socket.CloseEvent | string,
        ) {
          const bytes = Option.liftPredicate(chunk, (each) => each instanceof Uint8Array)
          const request = yield* heardIn(Option.getOrThrow(bytes))
          yield* Ref.update(heard, Array.append(request))
          yield* Queue.offerAll(spoken, answer(request))
        })

        const reader = Effect.succeed({
          pull: Effect.map(Queue.take(spoken), Array.of),
          upgrade: (options: Socket.TlsUpgradeOptions = {}) =>
            Ref.update(secured, Array.append(options)),
        })

        const writer = Effect.succeed({
          write: listen,
          writeAll: (chunks: ReadonlyArray<Uint8Array | string>) =>
            Effect.forEach(chunks, listen, { discard: true }),
        })

        return Context.make(DirectoryServer, DirectoryServer.of({ heard, secured })).pipe(
          Context.add(Socket.Socket, Socket.make({ reader, writer })),
        )
      }),
    )
}
