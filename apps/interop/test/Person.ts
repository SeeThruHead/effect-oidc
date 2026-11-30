import { Effect, Record, Ref } from "effect"
import { Cookies, FetchHttpClient, HttpClient, HttpClientRequest } from "effect/http"
import { issuer } from "./Served.ts"

export const person = Effect.gen(function* () {
  const jar = yield* Ref.make<Readonly<Record<string, string>>>({})
  const http = yield* HttpClient.HttpClient

  const send = Effect.fnUntraced(function* (request: HttpClientRequest.HttpClientRequest) {
    const held = yield* Ref.get(jar)
    const cookie = Record.toEntries(held).map(([name, value]) => `${name}=${value}`)
    const response = yield* http
      .execute(HttpClientRequest.setHeader(request, "cookie", cookie.join("; ")))
      .pipe(Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }))
    yield* Ref.update(jar, (all) => ({ ...all, ...Cookies.toRecord(response.cookies) }))

    return new URL(response.headers["location"] ?? "/", issuer)
  })

  const submit = (path: string, form: Readonly<Record<string, string>>) =>
    send(HttpClientRequest.post(`${issuer}${path}`).pipe(HttpClientRequest.bodyUrlParams(form)))

  const open = (url: string) => send(HttpClientRequest.get(url))

  const signIn = Effect.fnUntraced(function* (url: string) {
    const { pathname } = yield* open(url)

    return yield* submit(`${pathname}/sign-in`, { username: "ada", password: "lovelace" })
  })

  return { open, signIn, submit }
})
