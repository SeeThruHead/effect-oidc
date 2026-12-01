import {
  AuthorizationChecks,
  AuthorizationDemands,
  AuthorizationFields,
} from "@effect-oidc/provider/authorization/Authorization"
import type { Client } from "@effect-oidc/provider/client/Client"
import { AccessDenied, orServerError } from "@effect-oidc/provider/endpoint/OAuthError"
import { Effect, Layer, Option, Schema } from "effect"
import { AuditLog, fromInside } from "../audit/AuditLog.ts"
import { GroupId, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ allowed_groups: Schema.optionalKey(Schema.Array(GroupId)) }),
)

export const mayUse = (client: Client, user: Pick<User, "groups">): boolean =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => false,
    onSome: ({ allowed_groups }) =>
      allowed_groups === undefined || allowed_groups.some((group) => user.groups.includes(group)),
  })

const decodeFactors = Schema.decodeUnknownOption(
  Schema.Struct({ second_factor: Schema.Literal(true) }),
)

const needsSecondFactor = (client: Client): boolean => Option.isSome(decodeFactors(client.metadata))

const SECOND_FACTORS = ["hwk", "mfa"]

export const hasSecondFactor = (amr: ReadonlyArray<string> = []): boolean =>
  SECOND_FACTORS.some((factor) => amr.includes(factor))

const denied = new AccessDenied({ description: "you are not in a group that may use this app" })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const checks = yield* AuthorizationChecks
    const demands = yield* AuthorizationDemands
    const fields = yield* AuthorizationFields
    const users = yield* Users
    const audit = yield* AuditLog

    const refuse = Effect.fnUntraced(function* (client: Client, account: User["id"]) {
      yield* audit.append({ _tag: "AppRefused", client: client.id }, account, fromInside)

      return yield* denied
    })

    yield* checks.add("allowed_groups", ({ client, session }) =>
      Effect.gen(function* () {
        const { account } = session.signIn
        const found = yield* users.find(account)
        const allowed = Option.filter(found, (user) => !user.disabled && mayUse(client, user))
        if (Option.isNone(allowed)) return yield* refuse(client, account)
      }).pipe(orServerError),
    )

    yield* demands.add(
      "second_factor",
      ({ client, session }) => !needsSecondFactor(client) || hasSecondFactor(session.signIn.amr),
    )

    yield* fields.add("audit", ({ client, session }) =>
      audit
        .append({ _tag: "AppAuthorized", client: client.id }, session.signIn.account, fromInside)
        .pipe(
          Effect.catch((error) => Effect.logError(error)),
          Effect.as({}),
        ),
    )
  }),
)
