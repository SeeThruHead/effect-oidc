import {
  Endpoints,
  type Answer,
  type Call,
  type Endpoint,
  type Method,
} from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { BrowserToken, SessionToken } from "../identifier/Ids.ts"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, type HttpServerResponse } from "effect/http"
import * as BrowserCookies from "./BrowserCookies.ts"
import { HttpOptions, type CertificateHeader } from "./HttpOptions.ts"
import * as CrossOrigin from "./internal/CrossOrigin.ts"
import * as Replies from "./Replies.ts"

const FORM = "application/x-www-form-urlencoded"

type Pairs = ReadonlyArray<readonly [string, string]>

const decodeSession = Schema.decodeUnknownOption(SessionToken)

const decodeBrowser = Schema.decodeUnknownOption(BrowserToken)

const queryOf = (request: HttpServerRequest.HttpServerRequest): Pairs => [
  ...new URL(request.url, "http://localhost").searchParams.entries(),
]

const isForm = (request: HttpServerRequest.HttpServerRequest): boolean =>
  (request.headers["content-type"] ?? "").toLowerCase().startsWith(FORM)

const isJson = (request: HttpServerRequest.HttpServerRequest): boolean =>
  (request.headers["content-type"] ?? "").toLowerCase().startsWith("application/json")

export const formOf = Effect.fnUntraced(function* (request: HttpServerRequest.HttpServerRequest) {
  const text = yield* request.text
  const pairs: Pairs = [...new URLSearchParams(text).entries()]

  return pairs
})

const parametersOf = (request: HttpServerRequest.HttpServerRequest) =>
  request.method === "POST" && isForm(request)
    ? formOf(request)
    : Effect.succeed(request.method === "POST" ? [] : queryOf(request))

export const browserOf = (
  request: HttpServerRequest.HttpServerRequest,
): Pick<Call, "browser" | "session"> => ({
  ...Option.match(decodeBrowser(request.cookies[BrowserCookies.browser]), {
    onNone: () => ({}),
    onSome: (browser) => ({ browser }),
  }),
  ...Option.match(decodeSession(request.cookies[BrowserCookies.session]), {
    onNone: () => ({}),
    onSome: (session) => ({ session }),
  }),
})

const proofsOf = (
  { headers }: HttpServerRequest.HttpServerRequest,
  { certificateHeader }: CertificateHeader,
): Call["proofs"] => {
  const proof = headers["dpop"]
  const certificate = certificateHeader === undefined ? undefined : headers[certificateHeader]

  return {
    ...(proof === undefined ? {} : { dpop: proof }),
    ...(certificate === undefined ? {} : { certificate }),
  }
}

export const callOf = Effect.fnUntraced(function* (
  request: HttpServerRequest.HttpServerRequest,
  method: Method,
  options: CertificateHeader,
) {
  const { authorization } = request.headers
  const call: Call = {
    parameters: yield* parametersOf(request),
    method,
    proofs: proofsOf(request, options),
    ...browserOf(request),
    ...(authorization === undefined ? {} : { authorization }),
    ...(isJson(request) ? { body: yield* request.json } : {}),
  }

  return call
})

export const respond = (
  answer: Answer,
  options: HttpOptions["Service"],
): HttpServerResponse.HttpServerResponse =>
  BrowserCookies.apply(answer, Replies.responseTo(answer.reply, options), options)

export const handle = (endpoint: Endpoint, method: Method, options: HttpOptions["Service"]) =>
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const call = yield* Effect.option(callOf(request, method, options))
    if (Option.isNone(call)) return Replies.unreadable

    const answer = yield* endpoint.handle(call.value)
    const response = respond(answer, options)

    return endpoint.crossOrigin === true ? CrossOrigin.open(response) : response
  }).pipe(Effect.withSpan(`Endpoint.${endpoint.name}`))

export const layerExcept = (names: ReadonlyArray<string>) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const endpoints = yield* Features.view(Endpoints)
      const options = yield* HttpOptions
      const all = yield* endpoints.all
      const installed = all.filter(({ name }) => !names.includes(name))

      yield* Effect.forEach(installed, (endpoint) =>
        Effect.forEach(endpoint.methods, (method) =>
          router.add(method, Replies.pathOf(endpoint.path), handle(endpoint, method, options)),
        ),
      )
      yield* Effect.forEach(
        installed.filter(({ crossOrigin }) => crossOrigin === true),
        ({ methods, path }) =>
          router.add("OPTIONS", Replies.pathOf(path), CrossOrigin.preflight(methods)),
      )
    }),
  )

export const layer = layerExcept([])
