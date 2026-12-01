import { Approvers } from "@effect-oidc/provider/approval/Approvers"
import { Context, Effect, Layer, Record, Ref, Schema } from "effect"
import {
  Cookies,
  FetchHttpClient,
  HttpClient,
  HttpClientRequest,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from "effect/http"
import { account, username } from "./Fixtures.ts"

class LastAsked extends Context.Service<LastAsked, Ref.Ref<string>>()(
  "@effect-oidc/conformance/LastAsked",
) {}

const Remembered = Layer.effect(LastAsked, Ref.make(""))

const decodeAction = HttpServerRequest.schemaSearchParams(
  Schema.Struct({ action: Schema.Literals(["allow", "deny"]) }),
)

const pathOf = (url: string): string => new URL(url, "http://op.test").pathname

const answeredAt = Effect.fnUntraced(function* (own: string, url: string, choice: string) {
  const plain = yield* HttpClient.HttpClient
  const jar = yield* Ref.make<Readonly<Record<string, string>>>({})

  const go = Effect.fnUntraced(function* (request: HttpClientRequest.HttpClientRequest) {
    const held = yield* Ref.get(jar)
    const cookie = Record.toEntries(held).map(([name, value]) => `${name}=${value}`)
    const response = yield* plain
      .execute(HttpClientRequest.setHeader(request, "cookie", cookie.join("; ")))
      .pipe(Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }))
    yield* Ref.update(jar, (all) => ({ ...all, ...Cookies.toRecord(response.cookies) }))

    return pathOf(response.headers["location"] ?? "/")
  })

  const submit = (path: string, form: Readonly<Record<string, string | Array<string>>>) =>
    go(HttpClientRequest.post(`${own}${path}`).pipe(HttpClientRequest.bodyUrlParams(form)))

  const asked = yield* go(HttpClientRequest.get(`${own}${pathOf(url)}`))
  const consent = yield* submit(`${asked}/sign-in`, { username, password: "any" })

  return yield* submit(`${consent}/${choice}`, { scope: ["openid", "offline_access"] })
})

export const layerApprovers = Layer.effect(
  Approvers,
  Effect.map(LastAsked, (last) =>
    Approvers.of({
      find: () => Effect.succeedSome(account.id),
      ask: ({ url }) => Ref.set(last, url),
    }),
  ),
).pipe(Layer.provideMerge(Remembered))

export const layerRoute = (port: number) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const last = yield* LastAsked
      const http = yield* HttpClient.HttpClient

      yield* router.add(
        "POST",
        "/conformance/ciba",
        Effect.gen(function* () {
          const { action } = yield* decodeAction
          const url = yield* Ref.get(last)
          const choice = action === "allow" ? "consent" : "deny"
          const path = yield* answeredAt(`http://127.0.0.1:${port}`, url, choice)

          return HttpServerResponse.jsonUnsafe({ path })
        }).pipe(Effect.provideService(HttpClient.HttpClient, http)),
      )
    }),
  ).pipe(Layer.provide(FetchHttpClient.layer))
