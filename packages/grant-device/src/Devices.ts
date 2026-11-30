import { Authorization } from "@effect-oidc/core/Authorization"
import type { AuthorizationRequest } from "@effect-oidc/core/AuthorizationRequest"
import { allowsGrant, type Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { Continuations } from "@effect-oidc/core/Continuations"
import type { Answer } from "@effect-oidc/core/Endpoint"
import type { Grant } from "@effect-oidc/core/Grant"
import { Grants } from "@effect-oidc/core/Grants"
import {
  BrowserToken,
  ClientId,
  GrantId,
  Scope,
  SecretHash,
  type SessionToken,
} from "@effect-oidc/core/Ids"
import { nothingPerformed } from "@effect-oidc/core/Interaction"
import { orServerError } from "@effect-oidc/core/OAuthError"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Extensions } from "@effect-oidc/core/RequestExtensions"
import * as Rule from "@effect-oidc/core/Rule"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Sessions } from "@effect-oidc/core/Sessions"
import * as Table from "@effect-oidc/core/Table"
import { RedirectUri } from "@effect-oidc/core/Uris"
import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { SecureRandom } from "effect/crypto"
import * as DeviceLifecycle from "./DeviceLifecycle.ts"

export const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

export const VERIFY_PATH = "/device"

const CONTINUATION = "device"

const LIFETIME = Duration.minutes(10)

const INTERVAL_SECONDS = 5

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

const Device = Schema.Struct({
  key: SecretHash,
  client: ClientId,
  scopes: Schema.Array(Scope),
  extensions: Extensions.pipe(Schema.withDecodingDefaultKey(Effect.succeed({}))),
  expiresAt: Schema.DateTimeUtc,
  interval: Schema.Int,
  nextPollAt: Schema.Int,
  denied: Schema.Boolean,
  redeemed: Schema.Boolean,
  grant: Schema.optionalKey(GrantId),
})
type Device = typeof Device.Type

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

export type Polled =
  | { readonly outcome: "Redeemed"; readonly device: Device }
  | {
      readonly outcome: "Denied" | "Expired" | "Pending" | "TooSoon" | "Unknown"
    }

const isUnknown = Schema.is(DeviceCodeUnknown)

const unavailable = Effect.mapError((cause: unknown) => new DevicesUnavailable({ cause }))

const settle = Effect.mapError((error: unknown) =>
  isUnknown(error) ? error : new DevicesUnavailable({ cause: error }),
)

const secondsOf = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

const factsOf = (device: Device): DeviceLifecycle.DeviceFacts => ({
  approved: device.grant !== undefined,
  denied: device.denied,
  redeemed: device.redeemed,
  interval: device.interval,
  nextPollAt: device.nextPollAt,
  expiresAt: secondsOf(device.expiresAt),
  deviceClient: device.client,
})

const withFacts = (device: Device, facts: DeviceLifecycle.DeviceFacts): Device => ({
  ...device,
  denied: facts.denied,
  redeemed: facts.redeemed,
  interval: facts.interval,
  nextPollAt: facts.nextPollAt,
})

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
    ) => Effect.Effect<Polled, DevicesUnavailable>
    readonly verify: (visit: {
      readonly code: Option.Option<UserCode>
      readonly browser: Option.Option<BrowserToken>
      readonly session: Option.Option<SessionToken>
    }) => Effect.Effect<Answer, DeviceCodeUnknown | DevicesUnavailable>
  }
>()("@effect-oidc/grant-device/Devices") {
  static readonly layer = Layer.effect(
    Devices,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authorization = yield* Authorization
      const clients = yield* ClientRegistry
      const continuations = yield* Continuations
      const grants = yield* Grants
      const random = yield* SecureRandom.SecureRandom
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const devices = yield* Table.make("devices", Device)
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
        const device: Device = {
          key,
          client: client.id,
          scopes,
          extensions,
          expiresAt,
          interval: INTERVAL_SECONDS,
          nextPollAt: 0,
          denied: false,
          redeemed: false,
        }
        yield* devices.insert(key, device, { expiresAt })
        yield* named.insert(userCode, { device: key, expiresAt }, { expiresAt })

        const started: Started = {
          deviceCode,
          userCode,
          verificationUri,
          expiresIn: Duration.toSeconds(LIFETIME),
          interval: INTERVAL_SECONDS,
        }

        return started
      }, unavailable)

      const approved = Effect.fn("Devices.approved")(function* (
        code: DeviceCode,
        client: ClientId,
      ) {
        const key = yield* secrets.hash(code)
        const found = yield* devices.find(key)

        return found.pipe(
          Option.filter((device) => device.client === client && !device.redeemed),
          Option.flatMap(({ grant }) => Option.fromUndefinedOr(grant)),
        )
      }, unavailable)

      const poll = Effect.fn("Devices.poll")(function* (
        code: DeviceCode,
        client: ClientId,
        seen: Option.Option<GrantId>,
      ) {
        const now = yield* DateTime.now
        const key = yield* secrets.hash(code)
        const polled = yield* devices.change(key, (device) => {
          const verdict = Rule.decide(DeviceLifecycle.poll, {
            ...factsOf(device),
            approved: Option.isSome(seen),
            now: secondsOf(now),
            nextIfPolled: secondsOf(now) + device.interval,
            client,
          })
          const value = withFacts(device, verdict.facts)

          return { value, result: { outcome: verdict.outcome, device: value } }
        })
        const unknown: Polled = { outcome: "Unknown" }

        return Option.match(polled, {
          onNone: () => unknown,
          onSome: ({ device, outcome }): Polled => {
            if (outcome === "WrongClient" || outcome === "Used") return unknown

            return outcome === "Redeemed" ? { outcome, device } : { outcome }
          },
        })
      }, unavailable)

      const deviceNamed = Effect.fnUntraced(function* (code: Option.Option<UserCode>) {
        const name = yield* Effect.transposeOption(Option.map(code, named.find))
        const device = yield* Effect.transposeOption(
          Option.map(Option.flatten(name), (entry) => devices.find(entry.device)),
        )
        const now = yield* DateTime.now
        const open = Option.flatten(device).pipe(
          Option.filter(({ expiresAt }) => DateTime.isLessThan(now, expiresAt)),
          Option.filter(({ denied, grant }) => grant === undefined && !denied),
        )
        if (Option.isNone(open)) return yield* new DeviceCodeUnknown()

        return open.value
      })

      const clientOf = Effect.fnUntraced(function* (device: Device) {
        const found = yield* clients.find(device.client)
        const allowed = Option.filter(found, (client) => allowsGrant(client, GRANT_TYPE))
        if (Option.isNone(allowed)) return yield* new DeviceCodeUnknown()

        return allowed.value
      })

      const requestFor = (device: Device): AuthorizationRequest => ({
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

      const approveWith = Effect.fnUntraced(function* (key: string, grant: Grant) {
        const now = yield* DateTime.now
        const outcome = yield* devices.change(key, (device) => {
          const verdict = Rule.decide(DeviceLifecycle.approve, {
            ...factsOf(device),
            now: secondsOf(now),
          })
          const value = withFacts(device, verdict.facts)
          const isApproved = verdict.outcome === "Approved"

          return {
            value: isApproved ? { ...value, grant: grant.id } : value,
            result: verdict.outcome,
          }
        })
        const isApproved = Option.contains(outcome, "Approved")
        if (!isApproved) yield* grants.revoke(grant.id)

        return isApproved
      })

      const denyDevice = Effect.fnUntraced(function* (key: string) {
        const now = yield* DateTime.now
        yield* devices.change(key, (device) => {
          const verdict = Rule.decide(DeviceLifecycle.deny, {
            ...factsOf(device),
            now: secondsOf(now),
          })

          return { value: withFacts(device, verdict.facts), result: undefined }
        })
      })

      const ending = (result: "allowed" | "denied" | "late") => ({
        _tag: "Redirect" as const,
        location: `${verificationUri}/${result}`,
      })

      yield* continuations.add(CONTINUATION, {
        granted: (key, grant) =>
          approveWith(key, grant).pipe(
            Effect.map((isApproved) => ending(isApproved ? "allowed" : "late")),
            orServerError,
          ),
        refused: (key) =>
          denyDevice(key).pipe(
            Effect.catch((error) => Effect.logError(error)),
            Effect.as(ending("denied")),
          ),
      })

      return Devices.of({ start, approved, poll, verify })
    }),
  )
}
