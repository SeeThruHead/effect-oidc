import type { WebUrl } from "../identifier/Uris.ts"
import { Outgoing } from "../outgoing/Outgoing.ts"
import { Context, Duration, Effect, Layer, Schema, Stream } from "effect"
import { HttpClientRequest } from "effect/http"

const TIMEOUT = Duration.seconds(5)

const MAXIMUM_BYTES = 128 * 1024

export class DocumentUnavailable extends Schema.TaggedError<
  DocumentUnavailable,
  { readonly brand: unique symbol }
>()("DocumentUnavailable", { url: Schema.String, reason: Schema.Defect() }) {}

type Read = { readonly text: string; readonly bytes: number }

const nothingRead: Read = { text: "", bytes: 0 }

export class ClientDocuments extends Context.Service<
  ClientDocuments,
  {
    readonly mayFetch: (url: URL) => boolean
    readonly text: (url: WebUrl) => Effect.Effect<string, DocumentUnavailable>
  }
>()("@effect-oidc/provider/client-documents/ClientDocuments") {
  static readonly layer = Layer.effect(
    ClientDocuments,
    Effect.gen(function* () {
      const outgoing = yield* Outgoing

      const bounded = Effect.fnUntraced(function* (read: Read, chunk: Uint8Array) {
        const bytes = read.bytes + chunk.length
        if (bytes > MAXIMUM_BYTES)
          return yield* new DocumentUnavailable({ url: "", reason: "the document is too large" })

        return { bytes, text: read.text + new TextDecoder().decode(chunk) }
      })

      const text = Effect.fn("ClientDocuments.text")(function* (url: WebUrl) {
        const read = yield* outgoing.client.execute(HttpClientRequest.get(url)).pipe(
          Effect.flatMap((response) =>
            Stream.runFoldEffect(response.stream, () => nothingRead, bounded),
          ),
          Effect.timeout(TIMEOUT),
          Effect.mapError((reason) => new DocumentUnavailable({ url, reason })),
        )

        return read.text
      })

      return ClientDocuments.of({ mayFetch: outgoing.mayName, text })
    }),
  )
}
