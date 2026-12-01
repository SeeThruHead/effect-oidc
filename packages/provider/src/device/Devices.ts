import * as Features from "../feature/Features.ts"
import { Authorization } from "../authorization/Authorization.ts"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import { allowsGrant, type Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Continuations } from "../authorization/Continuations.ts"
import type { Answer } from "../endpoint/Endpoint.ts"
import {
  BrowserToken,
  SecretHash,
  type ClientId,
  type GrantId,
  type Scope,
  type SessionToken,
} from "../identifier/Ids.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import { orServerError } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { Extensions } from "../authorization/RequestExtensions.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions } from "../session/Sessions.ts"
import * as Table from "../storage/Table.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { SecureRandom } from "effect/crypto"
import type { Outcome } from "../polling/Polling.ts"
import * as Waiting from "../polling/Waiting.ts"

export const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

export const VERIFY_PATH = "/device"

const CONTINUATION = "device"

const LIFETIME = Duration.minutes(10)

const LETTERS = "BCDFGHJKLMNPQRSTVWXZ"

const CODE_LENGTH = 8

const RANDOM_BYTES = 32

const UNBIASED_BELOW = 240

export const DeviceCode = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/)).pipe(
  Schema.brand("DeviceCode"),
)
export type DeviceCode = typeof DeviceCode.Type

export const UserCode = Schema.String.check(Schema.isPattern(/^[B-DF-HJ-NP-TV-XZ]{8}$/)).pipe(
  Schema.brand("UserCode"),
)
export type UserCode = typeof UserCode.Type

const Named = Schema.Struct({ device: SecretHash, expiresAt: Schema.DateTimeUtc })

export class DeviceCodeUnknown extends Schema.TaggedError<
  DeviceCodeUnknown,
  { readonly brand: unique symbol }
>()("DeviceCodeUnknown", {}) {
  override get message() {
    return "that code is not right, or it has run out; check the device and try again"
  }
}

export class DevicesUnavailable extends Schema.TaggedError<
  DevicesUnavailable,
  { readonly brand: unique symbol }
>()("DevicesUnavailable", { cause: Schema.Defect() }) {}

export type Wanted = {
  readonly scopes: ReadonlyArray<Scope>
  readonly extensions: Extensions
}

export type Started = {
  readonly deviceCode: DeviceCode
  readonly userCode: UserCode
  readonly verificationUri: string
  readonly expiresIn: number
  readonly interval: number
}

const isUnknown = Schema.is(DeviceCodeUnknown)

const unavailable = Effect.mapError((cause: unknown) => new DevicesUnavailable({ cause }))

const settle = Effect.mapError((error: unknown) =>
  isUnknown(error) ? error : new DevicesUnavailable({ cause: error }),
)

const decodeUserCode = Schema.decodeOption(UserCode)

export const userCodeFrom = (typed: string): Option.Option<UserCode> =>
  decodeUserCode(typed.toUpperCase().replaceAll(/[^A-Z]/g, ""))

export const shownCode = (code: UserCode): string => `${code.slice(0, 4)}-${code.slice(4)}`

const lettersFrom = (bytes: Uint8Array): string =>
  Array.from(bytes)
    .filter((byte) => byte < UNBIASED_BELOW)
    .slice(0, CODE_LENGTH)
    .map((byte) => LETTERS.charAt(byte % LETTERS.length))
    .join("")

export class Devices extends Context.Service<
  Devices,
  {
    readonly start: (client: Client, wanted: Wanted) => Effect.Effect<Started, DevicesUnavailable>
    readonly approved: (
      code: DeviceCode,
      client: ClientId,
    ) => Effect.Effect<Option.Option<GrantId>, DevicesUnavailable>
    readonly poll: (
      code: DeviceCode,
      client: ClientId,
      seen: Option.Option<GrantId>,
    ) => Effect.Effect<Outcome, DevicesUnavailable>
    readonly verify: (visit: {
      readonly code: Option.Option<UserCode>
      readonly browser: Option.Option<BrowserToken>
      readonly session: Option.Option<SessionToken>
    }) => Effect.Effect<Answer, DeviceCodeUnknown | DevicesUnavailable>
  }
>()("@effect-oidc/provider/device/Devices") {
  static readonly layer = Layer.effect(
    Devices,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authorization = yield* Authorization
      const clients = yield* ClientRegistry
      const random = yield* SecureRandom.SecureRandom
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const devices = yield* Waiting.make("devices")
      const named = yield* Table.makeSecret("device-user-codes", Named)
      const verificationUri = `${issuer}${VERIFY_PATH}`

      const mintUserCode = random.randomBytes(RANDOM_BYTES).pipe(
        Effect.flatMap((bytes) => Effect.fromOption(decodeUserCode(lettersFrom(bytes)))),
        Effect.eventually,
      )

      const start = Effect.fn("Devices.start")(function* (
        client: Client,
        { extensions, scopes }: Wanted,
      ) {
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, LIFETIME)
        const deviceCode = yield* secrets.mint((text) => DeviceCode.make(text))
        const userCode = yield* mintUserCode
        const key = yield* secrets.hash(deviceCode)
        yield* devices.insert({
          key,
          client: client.id,
          scopes,
          extensions,
          expiresAt,
          ...Waiting.unanswered,
        })
        yield* named.insert(userCode, { device: key, expiresAt }, { expiresAt })

        const started: Started = {
          deviceCode,
          userCode,
          verificationUri,
          expiresIn: Duration.toSeconds(LIFETIME),
          interval: Waiting.INTERVAL_SECONDS,
        }

        return started
      }, unavailable)

      const approved = Effect.fn("Devices.approved")(function* (
        code: DeviceCode,
        client: ClientId,
      ) {
        const key = yield* secrets.hash(code)

        return yield* devices.approved(key, client)
      }, unavailable)

      const poll = Effect.fn("Devices.poll")(function* (
        code: DeviceCode,
        client: ClientId,
        seen: Option.Option<GrantId>,
      ) {
        const key = yield* secrets.hash(code)

        return yield* devices.poll(key, client, seen)
      }, unavailable)

      const deviceNamed = Effect.fnUntraced(function* (code: Option.Option<UserCode>) {
        const name = yield* Effect.transposeOption(Option.map(code, named.find))
        const device = yield* Effect.transposeOption(
          Option.map(Option.flatten(name), (entry) => devices.open(entry.device)),
        )
        const open = Option.flatten(device)
        if (Option.isNone(open)) return yield* new DeviceCodeUnknown()

        return open.value
      })

      const clientOf = Effect.fnUntraced(function* (device: Waiting.Waiting) {
        const found = yield* clients.find(device.client)
        const allowed = Option.filter(found, (client) => allowsGrant(client, GRANT_TYPE))
        if (Option.isNone(allowed)) return yield* new DeviceCodeUnknown()

        return allowed.value
      })

      const requestFor = (device: Waiting.Waiting): AuthorizationRequest => ({
        client: device.client,
        responseType: GRANT_TYPE,
        target: {
          client: device.client,
          redirectUri: RedirectUri.make(verificationUri),
          mode: "query",
          continuation: { name: CONTINUATION, key: device.key },
        },
        scopes: device.scopes,
        prompts: ["consent"],
        extensions: device.extensions,
      })

      const verify = Effect.fn("Devices.verify")(function* (visit: {
        readonly code: Option.Option<UserCode>
        readonly browser: Option.Option<BrowserToken>
        readonly session: Option.Option<SessionToken>
      }) {
        const device = yield* deviceNamed(visit.code)
        const client = yield* clientOf(device)
        const session = yield* Effect.transposeOption(Option.map(visit.session, sessions.find))
        const browser = Option.isSome(visit.browser)
          ? visit.browser.value
          : yield* secrets.mint((text) => BrowserToken.make(text))
        const answered = yield* authorization.advance({
          client,
          request: requestFor(device),
          performed: nothingPerformed,
          browser,
          session: Option.flatten(session),
        })

        return { ...answered, browser }
      }, settle)

      const ending = (result: "allowed" | "denied" | "late") => ({
        _tag: "Redirect" as const,
        location: `${verificationUri}/${result}`,
      })

      yield* Features.add([
        Continuations.entry(CONTINUATION, {
          granted: (key, grant) =>
            devices.approve(key, grant).pipe(
              Effect.map((won) => ending(Option.isSome(won) ? "allowed" : "late")),
              orServerError,
            ),
          refused: (key) =>
            devices.deny(key).pipe(
              Effect.catch((error) => Effect.logError(error)),
              Effect.as(ending("denied")),
            ),
        }),
      ])

      return Devices.of({ start, approved, poll, verify })
    }),
  )
}
