import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import { WebUrl } from "@effect-oidc/core/Uris"
import { direct } from "@effect-oidc/outgoing/Outgoing"
import { BunHttpServer } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Context, Effect, Layer, Ref } from "effect"
import {
  FetchHttpClient,
  HttpClientRequest,
  HttpRouter,
  HttpServer,
  HttpServerResponse,
} from "effect/http"

class Visits extends Context.Service<Visits, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/tests/Visits",
) {
  static readonly layer = Layer.effect(Visits, Ref.make<ReadonlyArray<string>>([]))
}

const Routes = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const visits = yield* Visits
    const visited = (path: string) => Ref.update(visits, (all) => [...all, path])
    const moved = HttpServerResponse.redirect("/inside", { status: 307 })

    yield* router.add("*", "/moved", Effect.as(visited("/moved"), moved))
    yield* router.add(
      "*",
      "/inside",
      Effect.as(visited("/inside"), HttpServerResponse.text("kept inside")),
    )
  }),
)

const Served = HttpRouter.serve(Routes, { disableLogger: true, disableListenLog: true }).pipe(
  Layer.provideMerge(BunHttpServer.layer({ port: 0, hostname: "127.0.0.1" })),
  Layer.provideMerge(Visits.layer),
)

const Documents = ClientDocuments.layer({ mayFetch: ({ pathname }) => pathname === "/moved" })

const Reaching = Documents.pipe(
  Layer.provideMerge(FetchHttpClient.layer),
  Layer.provideMerge(Served),
)

const addressOf = (path: string) =>
  HttpServer.addressFormattedWith((address) => Effect.succeed(WebUrl.make(`${address}${path}`)))

layer(Reaching)("an address an app names", (it) => {
  it.effect("is not read where it sends us on to", () =>
    Effect.gen(function* () {
      const visits = yield* Visits
      const documents = yield* ClientDocuments
      const url = yield* addressOf("/moved")
      const error = yield* Effect.flip(documents.text(url))
      const all = yield* Ref.get(visits)

      assert.strictEqual(error._tag, "DocumentUnavailable")
      assert.notInclude(all, "/inside")
    }),
  )

  it.effect("is not told anything where it sends us on to, whatever the app set for fetch", () =>
    Effect.gen(function* () {
      const visits = yield* Visits
      const http = yield* direct
      const url = yield* addressOf("/moved")
      const post = HttpClientRequest.post(url).pipe(HttpClientRequest.bearerToken("secret"))
      const error = yield* http
        .execute(post)
        .pipe(
          Effect.provideService(FetchHttpClient.RequestInit, { redirect: "follow" }),
          Effect.flip,
        )
      const all = yield* Ref.get(visits)

      assert.strictEqual(error.response?.status, 307)
      assert.notInclude(all, "/inside")
    }),
  )
})
