import { Context, Effect, Layer, Option, Ref, Schema } from "effect"
import { HttpClient, HttpClientResponse, type HttpClientRequest } from "effect/http"
import * as Reached from "./Reached.ts"

type Resource = Readonly<Record<string, Schema.Json>>

export type Held = Readonly<Record<string, ReadonlyArray<Resource>>>

export type Heard = {
  readonly method: string
  readonly path: string
  readonly authorization: string
  readonly contentType: string
}

const decodeBody = Schema.decodeUnknownOption(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)),
)

const bodyOf = (request: HttpClientRequest.HttpClientRequest): Resource =>
  request.body._tag === "Uint8Array"
    ? Option.getOrElse(decodeBody(new TextDecoder().decode(request.body.body)), () => ({}))
    : {}

export class ScimServer extends Context.Service<
  ScimServer,
  {
    readonly held: Ref.Ref<Held>
    readonly heard: Ref.Ref<ReadonlyArray<Heard>>
    readonly refusing: Ref.Ref<ReadonlyArray<string>>
    readonly pageSize: Ref.Ref<number>
  }
>()("@effect-oidc/end-to-end/ScimServer") {}

const Web = Layer.effectContext(
  Effect.gen(function* () {
    const held = yield* Ref.make<Held>({ Users: [], Groups: [] })
    const heard = yield* Ref.make<ReadonlyArray<Heard>>([])
    const refusing = yield* Ref.make<ReadonlyArray<string>>([])
    const pageSize = yield* Ref.make(2)
    const nextId = yield* Ref.make(1)

    const page = Effect.fnUntraced(function* (kind: string, url: URL) {
      const all = (yield* Ref.get(held))[kind] ?? []
      const size = yield* Ref.get(pageSize)
      const start = Number(url.searchParams.get("startIndex") ?? "1") - 1

      return { totalResults: all.length, Resources: all.slice(start, start + size) }
    })

    const write = (
      kind: string,
      change: (all: ReadonlyArray<Resource>) => ReadonlyArray<Resource>,
    ) => Ref.update(held, (current) => ({ ...current, [kind]: change(current[kind] ?? []) }))

    const answer = Effect.fnUntraced(function* (
      request: HttpClientRequest.HttpClientRequest,
      url: URL,
    ) {
      const [, , kind = "", id = ""] = url.pathname.split("/")
      const body = bodyOf(request)
      switch (request.method) {
        case "GET":
          return yield* page(kind, url)
        case "POST": {
          const made = { ...body, id: `r${yield* Ref.getAndUpdate(nextId, (last) => last + 1)}` }
          yield* write(kind, (all) => [...all, made])

          return made
        }
        case "PUT":
          yield* write(kind, (all) =>
            all.map((each) => (each["id"] === id ? { ...body, id } : each)),
          )

          return {}
        default:
          yield* write(kind, (all) => all.filter((each) => each["id"] !== id))

          return {}
      }
    })

    const client = HttpClient.make(
      Effect.fnUntraced(function* (request, url) {
        const down = yield* Ref.get(refusing)
        yield* Ref.update(heard, (all) => [
          ...all,
          {
            method: request.method,
            path: url.pathname,
            authorization: request.headers["authorization"] ?? "",
            contentType: request.headers["content-type"] ?? "",
          },
        ])
        const isRefused = down.some((each) => `${request.method} ${url.pathname}`.includes(each))
        const body = isRefused ? {} : yield* answer(request, url)

        return HttpClientResponse.fromWeb(
          request,
          Response.json(body, { status: isRefused ? 500 : 200 }),
        )
      }),
    )

    return Context.make(ScimServer, { held, heard, refusing, pageSize }).pipe(
      Context.add(HttpClient.HttpClient, client),
    )
  }),
)

export const layer = Reached.layer.pipe(Layer.provideMerge(Web))
