import type { WebUrl } from "@effect-oidc/core/Uris"
import { Context, Duration, Effect, Layer, Schema, type Redacted } from "effect"
import {
  HttpClient,
  HttpClientRequest,
  HttpClientResponse,
  type HttpClientError,
  type HttpBody,
} from "effect/http"

const TIMEOUT = Duration.seconds(10)

const PAGE_SIZE = 100

const MEDIA_TYPE = "application/scim+json"

const USER = "urn:ietf:params:scim:schemas:core:2.0:User"

const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"

export const RemoteId = Schema.NonEmptyString.pipe(Schema.brand("RemoteId"))
export type RemoteId = typeof RemoteId.Type

export const ExternalId = Schema.NonEmptyString.pipe(Schema.brand("ExternalId"))
export type ExternalId = typeof ExternalId.Type

const text = Schema.optionalKey(Schema.NullOr(Schema.String))

const list = Schema.optionalKey(
  Schema.NullOr(Schema.Array(Schema.Struct({ value: Schema.String }))),
)

export const RemoteUser = Schema.Struct({
  id: RemoteId,
  externalId: text,
  userName: Schema.String,
  displayName: text,
  name: Schema.optionalKey(Schema.NullOr(Schema.Struct({ givenName: text, familyName: text }))),
  emails: list,
  active: Schema.optionalKey(Schema.NullOr(Schema.Boolean)),
})
export type RemoteUser = typeof RemoteUser.Type

export const RemoteGroup = Schema.Struct({
  id: RemoteId,
  externalId: text,
  displayName: Schema.String,
  members: list,
})
export type RemoteGroup = typeof RemoteGroup.Type

export type Person = {
  readonly externalId: ExternalId
  readonly userName: string
  readonly givenName: string
  readonly familyName: string
  readonly displayName: string
  readonly email: string
  readonly active: boolean
}

export type Team = {
  readonly externalId: ExternalId
  readonly displayName: string
  readonly members: ReadonlyArray<RemoteId>
}

export type Target = { readonly endpoint: WebUrl; readonly token: Redacted.Redacted }

export class ScimFailed extends Schema.TaggedError<ScimFailed, { readonly brand: unique symbol }>()(
  "ScimFailed",
  { step: Schema.String, cause: Schema.Defect() },
) {
  override get message() {
    return `the app could not ${this.step}: ${String(this.cause)}`
  }
}

type Asked<A> = Effect.Effect<A, ScimFailed>

export type Session = {
  readonly users: Asked<ReadonlyArray<RemoteUser>>
  readonly groups: Asked<ReadonlyArray<RemoteGroup>>
  readonly createUser: (person: Person) => Asked<RemoteId>
  readonly replaceUser: (id: RemoteId, person: Person) => Asked<void>
  readonly createGroup: (team: Team) => Asked<RemoteId>
  readonly replaceGroup: (id: RemoteId, team: Team) => Asked<void>
  readonly removeGroup: (id: RemoteId) => Asked<void>
}

type Page<A> = { readonly Resources: ReadonlyArray<A>; readonly totalResults: number }

type PageError = HttpClientError.HttpClientError | Schema.SchemaError

const resources = <A>(resource: Schema.ConstraintCodec<A, unknown>) =>
  Schema.Array(resource).pipe(Schema.withDecodingDefaultKey(Effect.succeed([])))

const readUsers = HttpClientResponse.schemaBodyJson(
  Schema.Struct({ totalResults: Schema.Int, Resources: resources(RemoteUser) }),
)

const readGroups = HttpClientResponse.schemaBodyJson(
  Schema.Struct({ totalResults: Schema.Int, Resources: resources(RemoteGroup) }),
)

const readCreated = HttpClientResponse.schemaBodyJson(Schema.Struct({ id: RemoteId }))

export const emailsOf = ({ email }: Pick<Person, "email">): ReadonlyArray<string> =>
  email === "" ? [] : [email]

const userBody = (person: Person): Schema.Json => ({
  schemas: [USER],
  externalId: person.externalId,
  userName: person.userName,
  displayName: person.displayName,
  name: { givenName: person.givenName, familyName: person.familyName },
  emails: emailsOf(person).map((value) => ({ value, primary: true, type: "work" })),
  active: person.active,
})

const groupBody = (team: Team): Schema.Json => ({
  schemas: [GROUP],
  externalId: team.externalId,
  displayName: team.displayName,
  members: team.members.map((value) => ({ value })),
})

const asking = <A, E, R>(step: string, effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.timeout(TIMEOUT),
    Effect.mapError((cause) => new ScimFailed({ step, cause })),
    Effect.withSpan("Scim.ask", { attributes: { step } }),
  )

const USERS = "/Users"

const GROUPS = "/Groups"

const within = (collection: string, id: RemoteId): string =>
  `${collection}/${encodeURIComponent(id)}`

export class Scim extends Context.Service<Scim, { readonly open: (target: Target) => Session }>()(
  "@effect-oidc/scim/Scim",
) {
  static readonly layer = Layer.effect(
    Scim,
    Effect.map(HttpClient.HttpClient, (plain) => {
      const open = ({ endpoint, token }: Target): Session => {
        const http = plain.pipe(
          HttpClient.followRedirects(0),
          HttpClient.filterStatusOk,
          HttpClient.mapRequest((request) =>
            request.pipe(
              HttpClientRequest.prependUrl(endpoint.replace(/\/+$/, "")),
              HttpClientRequest.bearerToken(token),
              HttpClientRequest.accept(MEDIA_TYPE),
            ),
          ),
        )

        const send = Effect.fnUntraced(function* (
          request: HttpClientRequest.HttpClientRequest,
          body: Schema.Json,
        ): Effect.fn.Return<
          HttpClientResponse.HttpClientResponse,
          HttpBody.HttpBodyError | HttpClientError.HttpClientError
        > {
          const written = yield* HttpClientRequest.bodyJson(request, body)

          return yield* http.execute(
            HttpClientRequest.setHeader(written, "content-type", MEDIA_TYPE),
          )
        })

        const listAll = Effect.fnUntraced(function* <A>(
          path: string,
          read: (
            response: HttpClientResponse.HttpClientResponse,
          ) => Effect.Effect<Page<A>, PageError>,
          found: ReadonlyArray<A> = [],
        ): Effect.fn.Return<ReadonlyArray<A>, PageError | ScimFailed> {
          const request = HttpClientRequest.get(path, {
            urlParams: { startIndex: String(found.length + 1), count: String(PAGE_SIZE) },
          })
          const { Resources, totalResults } = yield* Effect.flatMap(http.execute(request), read)
          const all = [...found, ...Resources]
          if (all.length >= totalResults) return all
          if (Resources.length === 0)
            return yield* new ScimFailed({ step: "list", cause: "it left some out" })

          return yield* listAll(path, read, all)
        })

        const create = (step: string, path: string, body: Schema.Json) =>
          asking(
            step,
            Effect.flatMap(send(HttpClientRequest.post(path), body), readCreated).pipe(
              Effect.map(({ id }) => id),
            ),
          )

        const replace = (step: string, path: string, body: Schema.Json) =>
          asking(step, Effect.asVoid(send(HttpClientRequest.put(path), body)))

        return {
          users: asking("list its people", listAll(USERS, readUsers)),
          groups: asking("list its groups", listAll(GROUPS, readGroups)),
          createUser: (person) => create(`add ${person.userName}`, USERS, userBody(person)),
          replaceUser: (id, person) =>
            replace(`change ${person.userName}`, within(USERS, id), userBody(person)),
          createGroup: (team) => create(`add ${team.displayName}`, GROUPS, groupBody(team)),
          replaceGroup: (id, team) =>
            replace(`change ${team.displayName}`, within(GROUPS, id), groupBody(team)),
          removeGroup: (id) =>
            asking(
              "remove a group",
              Effect.asVoid(http.execute(HttpClientRequest.delete(within(GROUPS, id)))),
            ),
        }
      }

      return Scim.of({ open })
    }),
  )
}
