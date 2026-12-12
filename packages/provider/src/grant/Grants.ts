import { Context, DateTime, Effect, Layer, Option, Schema, type Duration } from "effect"
import { AccountProvider } from "../account/AccountProvider.ts"
import { Endings } from "../account/Endings.ts"
import { Grant, factsOf, standOf, withFacts, type CodeBinding, type SignIn } from "./Grant.ts"
import {
  AccessToken,
  AuthorizationCode,
  ClientId,
  GrantId,
  RefreshToken,
  Scope,
  type AccountId,
  type CodeVerifier,
  type SessionId,
} from "../identifier/Ids.ts"
import type { ClaimSet, ClaimsRequest } from "../account/Claims.ts"
import { Bound } from "../token/Confirmations.ts"
import type { Extensions } from "../authorization/RequestExtensions.ts"
import * as Lifecycle from "./Lifecycle.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Rule from "../rule/Rule.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"

export class GrantsUnavailable extends Schema.TaggedError<
  GrantsUnavailable,
  { readonly brand: unique symbol }
>()("GrantsUnavailable", { cause: Schema.Defect() }) {}

export class GrantRefused extends Schema.TaggedError<
  GrantRefused,
  { readonly brand: unique symbol }
>()("GrantRefused", { reason: Schema.String }) {}

const CodeEntry = Schema.Struct({ grant: GrantId, expiresAt: Schema.DateTimeUtc })

const RefreshEntry = Schema.Struct({
  grant: GrantId,
  bound: Bound.pipe(Schema.withDecodingDefaultKey(Effect.succeed({}))),
  generation: Schema.Int,
  issuedAt: Schema.DateTimeUtc,
  expiresAt: Schema.DateTimeUtc,
})

const AccessEntry = Schema.Struct({
  grant: GrantId,
  holder: Schema.optionalKey(ClientId),
  scopes: Schema.Array(Scope),
  claims: Schema.Record(Schema.String, Schema.Json).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed({})),
  ),
  issuedAt: Schema.DateTimeUtc,
  expiresAt: Schema.DateTimeUtc,
})
export type Access = typeof AccessEntry.Type

export type NewGrant = {
  readonly client: ClientId
  readonly signIn?: SignIn
  readonly session?: SessionId
  readonly until?: DateTime.Utc
  readonly scopes: ReadonlyArray<Scope>
  readonly nonce?: string
  readonly claims?: ClaimsRequest
  readonly binding?: CodeBinding
  readonly extensions?: Extensions
}

export type NewAccess = {
  readonly claims?: ClaimSet
  readonly lifetime?: Duration.Duration
  readonly token?: Option.Option<AccessToken>
  readonly holder?: ClientId
}

export type NewRefresh = {
  readonly lifetime?: Duration.Duration
  readonly bound?: Bound
}

export type AccessGrant = {
  readonly grant: Grant
  readonly access: Access
  readonly holder: ClientId
}

export type RefreshGrant = {
  readonly grant: Grant
  readonly issuedAt: DateTime.Utc
  readonly expiresAt: DateTime.Utc
}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new GrantsUnavailable({ cause }))

const refusedUnless =
  <Outcome extends string>(wanted: Outcome) =>
  (outcome: Outcome): Effect.Effect<void, GrantRefused> =>
    outcome === wanted ? Effect.void : Effect.suspend(() => new GrantRefused({ reason: outcome }))

const unknownToken = new GrantRefused({ reason: "Unknown" })

const isRefused = Schema.is(GrantRefused)

const settle = <A, E>(
  effect: Effect.Effect<A, E>,
): Effect.Effect<A, GrantRefused | GrantsUnavailable> =>
  Effect.mapError(effect, (error) =>
    isRefused(error) ? error : new GrantsUnavailable({ cause: error }),
  )

const findOr = <A, E>(found: Effect.Effect<Option.Option<A>, E>) =>
  Effect.flatMap(
    unavailable(found),
    Option.match({ onNone: () => Effect.fail(unknownToken), onSome: Effect.succeed }),
  )

const millis = DateTime.toEpochMillis

export class Grants extends Context.Service<
  Grants,
  {
    readonly open: (grant: NewGrant) => Effect.Effect<Grant, GrantsUnavailable>
    readonly issueCode: (grant: Grant) => Effect.Effect<AuthorizationCode, GrantsUnavailable>
    readonly redeem: (request: {
      readonly code: AuthorizationCode
      readonly client: ClientId
      readonly redirectUri: string
      readonly verifier: Option.Option<CodeVerifier>
    }) => Effect.Effect<Grant, GrantRefused | GrantsUnavailable>
    readonly issueRefreshToken: (
      grant: Grant,
      options?: NewRefresh,
    ) => Effect.Effect<RefreshToken, GrantsUnavailable>
    readonly rotate: (request: {
      readonly token: RefreshToken
      readonly client: ClientId
    }) => Effect.Effect<Grant, GrantRefused | GrantsUnavailable>
    readonly granted: (
      token: RefreshToken,
    ) => Effect.Effect<Grant, GrantRefused | GrantsUnavailable>
    readonly boundTo: (
      token: RefreshToken,
    ) => Effect.Effect<Bound, GrantRefused | GrantsUnavailable>
    readonly coded: (
      code: AuthorizationCode,
    ) => Effect.Effect<Grant, GrantRefused | GrantsUnavailable>
    readonly issueAccessToken: (
      grant: Grant,
      scopes: ReadonlyArray<Scope>,
      options?: NewAccess,
    ) => Effect.Effect<AccessToken, GrantsUnavailable>
    readonly access: (
      token: AccessToken,
    ) => Effect.Effect<AccessGrant, GrantRefused | GrantsUnavailable>
    readonly refresh: (
      token: RefreshToken,
    ) => Effect.Effect<RefreshGrant, GrantRefused | GrantsUnavailable>
    readonly active: (id: GrantId) => Effect.Effect<Grant, GrantRefused | GrantsUnavailable>
    readonly forgetAccessToken: (token: AccessToken) => Effect.Effect<void, GrantsUnavailable>
    readonly revoke: (id: GrantId) => Effect.Effect<void, GrantsUnavailable>
    readonly ofSession: (
      session: SessionId,
    ) => Effect.Effect<ReadonlyArray<Grant>, GrantsUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<Grant>, GrantsUnavailable>
  }
>()("@effect-oidc/provider/grant/Grants") {
  static readonly layer = Layer.effect(
    Grants,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const accounts = yield* AccountProvider
      const endings = yield* Endings
      const secrets = yield* Secrets
      const grants = yield* Table.make("grants", Grant)
      const codes = yield* Table.makeSecret("codes", CodeEntry)
      const refreshes = yield* Table.makeSecret("refresh-tokens", RefreshEntry)
      const accesses = yield* Table.makeSecret("access-tokens", AccessEntry)

      const retainedUntil = (from: DateTime.Utc) =>
        DateTime.addDuration(
          DateTime.addDuration(from, lifetimes.refreshToken),
          lifetimes.accessToken,
        )

      const step = <Outcome extends string>(
        id: GrantId,
        decision: Rule.Decision<Outcome>,
        factsFor: (grant: Grant) => Lifecycle.GrantFacts,
      ) =>
        Effect.flatMap(
          grants.change(id, (grant) => {
            const verdict = Rule.decide(decision, factsFor(grant))
            const next = withFacts(grant, verdict.facts)

            return { value: next, result: { outcome: verdict.outcome, grant: next } }
          }),
          Option.match({
            onNone: () => Effect.fail(unknownToken),
            onSome: Effect.succeed,
          }),
        )

      const stands = Effect.fnUntraced(function* (grant: Grant) {
        if (grant.signIn === undefined) return grant

        const { signIn } = grant
        const ending = yield* unavailable(endings.of(signIn.account))
        const account = yield* unavailable(accounts.find(signIn.account))
        const now = yield* DateTime.now
        const known = { ...ending, hasAccount: Option.isSome(account), now }
        const { outcome } = Rule.decide(Lifecycle.stand, standOf(grant, signIn, known))
        yield* refusedUnless<typeof outcome>("Stands")(outcome)

        return grant
      })

      const open = Effect.fn("Grants.open")(function* (wanted: NewGrant) {
        const issuedAt = yield* DateTime.now
        const id = yield* secrets.mintId((text) => GrantId.make(text))
        const grant: Grant = {
          ...wanted,
          id,
          issuedAt,
          status: "Active",
          code: "Unused",
          generation: 0,
        }
        const tags = [
          ...(wanted.signIn === undefined ? [] : [`account:${wanted.signIn.account}`]),
          ...(wanted.session === undefined ? [] : [`session:${wanted.session}`]),
        ]

        yield* grants.insert(id, grant, { tags, expiresAt: retainedUntil(issuedAt) })

        return grant
      }, unavailable)

      const issueCode = Effect.fn("Grants.issueCode")(function* (grant: Grant) {
        const now = yield* DateTime.now
        const code = yield* secrets.mint((text) => AuthorizationCode.make(text))
        const expiresAt = DateTime.addDuration(now, lifetimes.code)

        yield* codes.insert(code, { grant: grant.id, expiresAt }, { expiresAt: retainedUntil(now) })

        return code
      }, unavailable)

      const redeem = Effect.fn("Grants.redeem")(function* (request: {
        readonly code: AuthorizationCode
        readonly client: ClientId
        readonly redirectUri: string
        readonly verifier: Option.Option<CodeVerifier>
      }) {
        const entry = yield* findOr(codes.find(request.code))
        const now = yield* DateTime.now
        const verifierDigest = yield* secrets.hash(Option.getOrElse(request.verifier, () => ""))
        const { outcome, grant } = yield* settle(
          step(entry.grant, Lifecycle.redeem, (current) => ({
            ...factsOf(current),
            now: millis(now),
            expiresAt: millis(entry.expiresAt),
            client: request.client,
            grantRedirectUri: current.binding?.redirectUri ?? "",
            redirectUri: request.redirectUri,
            challenged: current.binding?.challenge !== undefined,
            verified: Option.isSome(request.verifier),
            challenge: current.binding?.challenge ?? "",
            verifierDigest,
          })),
        )

        yield* refusedUnless<typeof outcome>("Redeemed")(outcome)

        return yield* stands(grant)
      })

      const issueRefreshToken = Effect.fn("Grants.issueRefreshToken")(function* (
        grant: Grant,
        { bound = {}, lifetime = lifetimes.refreshToken }: NewRefresh = {},
      ) {
        const issuedAt = yield* DateTime.now
        const token = yield* secrets.mint((text) => RefreshToken.make(text))
        const expiresAt = DateTime.addDuration(grant.issuedAt, lifetime)

        yield* refreshes.insert(
          token,
          { grant: grant.id, bound, generation: grant.generation, issuedAt, expiresAt },
          { expiresAt },
        )

        return token
      }, unavailable)

      const coded = Effect.fn("Grants.coded")(function* (code: AuthorizationCode) {
        const entry = yield* findOr(codes.find(code))

        return yield* findOr(grants.find(entry.grant))
      })

      const granted = Effect.fn("Grants.granted")(function* (token: RefreshToken) {
        const entry = yield* findOr(refreshes.find(token))

        return yield* findOr(grants.find(entry.grant))
      })

      const boundTo = Effect.fn("Grants.boundTo")(function* (token: RefreshToken) {
        const { bound } = yield* findOr(refreshes.find(token))

        return bound
      })

      const rotate = Effect.fn("Grants.rotate")(function* (request: {
        readonly token: RefreshToken
        readonly client: ClientId
      }) {
        const entry = yield* findOr(refreshes.find(request.token))
        const now = yield* DateTime.now
        const { outcome, grant } = yield* settle(
          step(entry.grant, Lifecycle.rotate, (current) => ({
            ...factsOf(current),
            now: millis(now),
            expiresAt: millis(entry.expiresAt),
            client: request.client,
            presented: entry.generation,
          })),
        )

        yield* refusedUnless<typeof outcome>("Rotated")(outcome)

        return yield* stands(grant)
      })

      const issueAccessToken = Effect.fn("Grants.issueAccessToken")(function* (
        grant: Grant,
        scopes: ReadonlyArray<Scope>,
        {
          claims = {},
          holder,
          lifetime = lifetimes.accessToken,
          token: formatted = Option.none(),
        }: NewAccess = {},
      ) {
        const issuedAt = yield* DateTime.now
        const token = Option.isSome(formatted)
          ? formatted.value
          : yield* secrets.mint((text) => AccessToken.make(text))
        const expiresAt = DateTime.addDuration(issuedAt, lifetime)

        yield* accesses.insert(
          token,
          {
            grant: grant.id,
            scopes,
            claims,
            issuedAt,
            expiresAt,
            ...(holder === undefined ? {} : { holder }),
          },
          { expiresAt },
        )

        return token
      }, unavailable)

      const access = Effect.fn("Grants.access")(function* (token: AccessToken) {
        const entry = yield* findOr(accesses.find(token))
        const grant = yield* findOr(grants.find(entry.grant))

        const now = yield* DateTime.now
        const { outcome } = Rule.decide(Lifecycle.use, {
          ...factsOf(grant),
          now: millis(now),
          expiresAt: millis(entry.expiresAt),
        })

        yield* refusedUnless<typeof outcome>("Usable")(outcome)
        yield* stands(grant)

        return { grant, access: entry, holder: entry.holder ?? grant.client }
      })

      const refresh = Effect.fn("Grants.refresh")(function* (token: RefreshToken) {
        const entry = yield* findOr(refreshes.find(token))
        const grant = yield* findOr(grants.find(entry.grant))

        const now = yield* DateTime.now
        const { outcome } = Rule.decide(Lifecycle.useRefresh, {
          ...factsOf(grant),
          now: millis(now),
          expiresAt: millis(entry.expiresAt),
          presented: entry.generation,
        })

        yield* refusedUnless<typeof outcome>("Usable")(outcome)
        yield* stands(grant)

        return { grant, issuedAt: entry.issuedAt, expiresAt: entry.expiresAt }
      })

      const active = Effect.fn("Grants.active")(function* (id: GrantId) {
        const grant = yield* findOr(grants.find(id))
        const now = yield* DateTime.now
        const { outcome } = Rule.decide(Lifecycle.use, {
          ...factsOf(grant),
          now: millis(now),
          expiresAt: millis(retainedUntil(grant.issuedAt)),
        })

        yield* refusedUnless<typeof outcome>("Usable")(outcome)

        return yield* stands(grant)
      })

      const forgetAccessToken = Effect.fn("Grants.forgetAccessToken")(function* (
        token: AccessToken,
      ) {
        yield* accesses.remove(token)
      }, unavailable)

      const revoke = Effect.fn("Grants.revoke")(
        function* (id: GrantId) {
          yield* step(id, Lifecycle.revoke, (current) => ({
            ...factsOf(current),
            client: current.client,
          }))
        },
        Effect.catchTag("GrantRefused", () => Effect.void),
        unavailable,
      )

      const ofSession = (session: SessionId) => unavailable(grants.tagged(`session:${session}`))

      const ofAccount = (account: AccountId) => unavailable(grants.tagged(`account:${account}`))

      return Grants.of({
        open,
        issueCode,
        coded,
        redeem,
        issueRefreshToken,
        granted,
        boundTo,
        rotate,
        issueAccessToken,
        access,
        refresh,
        active,
        forgetAccessToken,
        revoke,
        ofSession,
        ofAccount,
      })
    }),
  ).pipe(Layer.provide(Endings.layer))
}
