import type { WebUrl } from "@effect-oidc/core/Uris"
import { Context, Duration, Effect, Layer, Schema, Stream } from "effect"
import { HttpClient, HttpClientRequest } from "effect/http"

const TIMEOUT = Duration.seconds(5)

const MAXIMUM_BYTES = 128 * 1024

export class DocumentUnavailable extends Schema.TaggedError<
  DocumentUnavailable,
  { readonly brand: unique symbol }
>()("DocumentUnavailable", { url: Schema.String, reason: Schema.Defect() }) {}

export type MayFetch = (url: URL) => boolean

const privateAddress =
  /^(localhost|.*\.localhost|.*\.local|127\..*|10\..*|192\.168\..*|169\.254\..*|172\.(1[6-9]|2\d|3[01])\..*|0\..*|\[.*\])$/

export const publicOnly: MayFetch = (url) =>
  url.protocol === "https:" && !privateAddress.test(url.hostname)

type Read = { readonly text: string; readonly bytes: number }

const nothingRead: Read = { text: "", bytes: 0 }

export class ClientDocuments extends Context.Service<
  ClientDocuments,
  {
    readonly mayFetch: MayFetch
    readonly text: (url: WebUrl) => Effect.Effect<string, DocumentUnavailable>
  }
>()("@effect-oidc/client-documents/ClientDocuments") {
  static readonly layer = (options: { readonly mayFetch?: MayFetch } = {}) =>
    Layer.effect(
      ClientDocuments,
      Effect.gen(function* () {
        const mayFetch = options.mayFetch ?? publicOnly
        const http = (yield* HttpClient.HttpClient).pipe(
          HttpClient.followRedirects(0),
          HttpClient.filterStatusOk,
        )

        const bounded = Effect.fnUntraced(function* (read: Read, chunk: Uint8Array) {
          const bytes = read.bytes + chunk.length
          if (bytes > MAXIMUM_BYTES)
            return yield* new DocumentUnavailable({ url: "", reason: "the document is too large" })

          return { bytes, text: read.text + new TextDecoder().decode(chunk) }
        })

        const text = Effect.fn("ClientDocuments.text")(function* (url: WebUrl) {
          if (!mayFetch(new URL(url)))
            return yield* new DocumentUnavailable({ url, reason: "the address is not allowed" })

          const read = yield* http.execute(HttpClientRequest.get(url)).pipe(
            Effect.flatMap((response) =>
              Stream.runFoldEffect(response.stream, () => nothingRead, bounded),
            ),
            Effect.timeout(TIMEOUT),
            Effect.mapError((reason) => new DocumentUnavailable({ url, reason })),
          )

          return read.text
        })

        return ClientDocuments.of({ mayFetch, text })
      }),
    )
}
