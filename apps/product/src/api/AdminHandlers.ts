import { Effect } from "effect"
import { Administration } from "../admin/Administration.ts"
import { Apis } from "../apis/Apis.ts"
import { AuditLog } from "../audit/AuditLog.ts"
import { Clients, type NewSecret } from "../clients/Clients.ts"
import { Groups } from "../groups/Groups.ts"
import { Users } from "../users/Users.ts"
import { answering } from "./Answering.ts"
import { AdminRpcs, CurrentPerson } from "./Contract.ts"

const by = Effect.map(CurrentPerson, ({ user }) => user.id)

const newClient = ({ secret, view }: NewSecret) => ({ client: view, secret })

export const layer = AdminRpcs.toLayer(
  Effect.gen(function* () {
    const admin = yield* Administration
    const apis = yield* Apis
    const audit = yield* AuditLog
    const clients = yield* Clients
    const groups = yield* Groups
    const users = yield* Users

    return AdminRpcs.of({
      "users.list": () => answering(users.list),
      "users.create": ({ profile }) =>
        Effect.flatMap(by, (account) => admin.createPerson(account, profile)),
      "users.update": ({ id, profile }) =>
        Effect.flatMap(by, (account) => admin.updatePerson(account, id, profile)),
      "users.remove": ({ id }) => Effect.flatMap(by, (account) => admin.removePerson(account, id)),
      "users.link": ({ id }) => admin.invite(id),
      "users.signOut": ({ id }) => admin.signOut(id),
      "users.previewClaims": ({ id }) => admin.previewClaims(id),
      "groups.list": () => answering(groups.list),
      "groups.create": ({ claims, name }) =>
        Effect.flatMap(by, (account) => admin.createGroup(account, name, claims)),
      "groups.update": ({ group }) =>
        Effect.flatMap(by, (account) => admin.updateGroup(account, group)),
      "groups.remove": ({ id }) => Effect.flatMap(by, (account) => admin.removeGroup(account, id)),
      "apis.list": () => answering(apis.list),
      "apis.create": ({ details }) =>
        Effect.flatMap(by, (account) => admin.createApi(account, details)),
      "apis.update": ({ api }) => Effect.flatMap(by, (account) => admin.updateApi(account, api)),
      "apis.remove": ({ id }) => Effect.flatMap(by, (account) => admin.removeApi(account, id)),
      "clients.list": () => answering(clients.list),
      "clients.create": ({ settings }) =>
        Effect.flatMap(by, (account) => admin.createClient(account, settings)).pipe(
          Effect.map(newClient),
        ),
      "clients.update": ({ id, settings }) =>
        Effect.flatMap(by, (account) => admin.updateClient(account, id, settings)),
      "clients.newSecret": ({ id }) =>
        Effect.flatMap(by, (account) => admin.newSecret(account, id)).pipe(Effect.map(newClient)),
      "clients.dropOldSecrets": ({ id }) =>
        Effect.flatMap(by, (account) => admin.dropOldSecrets(account, id)),
      "clients.remove": ({ id }) =>
        Effect.flatMap(by, (account) => admin.removeClient(account, id)),
      "audit.list": () => answering(audit.all),
    })
  }),
)
