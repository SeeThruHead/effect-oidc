import { Array, Data, Effect, Option, Schema } from "effect"
import {
  emailsOf,
  ExternalId,
  type Person,
  type RemoteGroup,
  type RemoteId,
  type RemoteUser,
  type ScimFailed,
  type Session,
  type Team,
} from "./Scim.ts"

export const Owned = Schema.Struct({
  people: Schema.Array(ExternalId),
  groups: Schema.Array(ExternalId),
})
export type Owned = typeof Owned.Type

export type DesiredPerson = Omit<Person, "active">

export type DesiredGroup = Omit<Team, "members"> & { readonly members: ReadonlyArray<ExternalId> }

export type Desired = {
  readonly people: ReadonlyArray<DesiredPerson>
  readonly groups: ReadonlyArray<DesiredGroup>
}

export type Outcome = {
  readonly changes: number
  readonly problems: ReadonlyArray<string>
}

export type UserStep = Data.TaggedEnum<{
  Create: { readonly person: Person }
  Replace: { readonly id: RemoteId; readonly person: Person }
}>

export const UserStep = Data.taggedEnum<UserStep>()

export type GroupStep = Data.TaggedEnum<{
  Create: { readonly team: Team }
  Replace: { readonly id: RemoteId; readonly team: Team }
  Remove: { readonly id: RemoteId }
}>

export const GroupStep = Data.taggedEnum<GroupStep>()

type Remote = { readonly externalId?: string | null }

const orEmpty = (value: string | null | undefined): string => value ?? ""

const isFor =
  (id: ExternalId) =>
  ({ externalId }: Remote): boolean =>
    externalId === id

const ownerOf = ({ externalId }: Remote, owned: ReadonlyArray<ExternalId>) =>
  Array.findFirst(owned, (id) => id === externalId)

const textOfRemote = (user: RemoteUser): string =>
  [
    user.userName,
    orEmpty(user.displayName),
    orEmpty(user.name?.givenName),
    orEmpty(user.name?.familyName),
    ...(user.emails ?? []).map(({ value }) => value),
    user.active ?? true,
  ].join("\n")

const textOfPerson = (person: Person): string =>
  [
    person.userName,
    person.displayName,
    person.givenName,
    person.familyName,
    ...emailsOf(person),
    person.active,
  ].join("\n")

const wantedStep =
  (remote: ReadonlyArray<RemoteUser>) =>
  (desired: DesiredPerson): ReadonlyArray<UserStep> => {
    const person: Person = { ...desired, active: true }

    return Option.match(Array.findFirst(remote, isFor(person.externalId)), {
      onNone: () => [UserStep.Create({ person })],
      onSome: (user) =>
        textOfRemote(user) === textOfPerson(person)
          ? []
          : [UserStep.Replace({ id: user.id, person })],
    })
  }

const inactive = (user: RemoteUser, externalId: ExternalId): Person => ({
  externalId,
  userName: user.userName,
  displayName: orEmpty(user.displayName),
  givenName: orEmpty(user.name?.givenName),
  familyName: orEmpty(user.name?.familyName),
  email: orEmpty(user.emails?.[0]?.value),
  active: false,
})

const leavingStep =
  (desired: Desired, owned: Owned) =>
  (user: RemoteUser): ReadonlyArray<UserStep> => {
    if (user.active === false) return []
    const wanted = desired.people.map(({ externalId }) => externalId)

    return Option.match(ownerOf(user, Array.difference(owned.people, wanted)), {
      onNone: () => [],
      onSome: (id) => [UserStep.Replace({ id: user.id, person: inactive(user, id) })],
    })
  }

export const userSteps = (
  desired: Desired,
  owned: Owned,
  remote: ReadonlyArray<RemoteUser>,
): ReadonlyArray<UserStep> => [
  ...desired.people.flatMap(wantedStep(remote)),
  ...remote.flatMap(leavingStep(desired, owned)),
]

const textOfGroup = (name: string, members: ReadonlyArray<string>): string =>
  [name, ...members.toSorted()].join("\n")

const isSameGroup = (group: RemoteGroup, team: Team): boolean => {
  const members = (group.members ?? []).map(({ value }) => value)

  return textOfGroup(group.displayName, members) === textOfGroup(team.displayName, team.members)
}

const teamFrom =
  (remote: ReadonlyArray<RemoteUser>) =>
  (desired: DesiredGroup): Team => ({
    ...desired,
    members: remote
      .filter((user) => desired.members.some((id) => isFor(id)(user)))
      .map(({ id }) => id),
  })

const teamStep =
  (remote: ReadonlyArray<RemoteGroup>) =>
  (team: Team): ReadonlyArray<GroupStep> =>
    Option.match(Array.findFirst(remote, isFor(team.externalId)), {
      onNone: () => [GroupStep.Create({ team })],
      onSome: (group) =>
        isSameGroup(group, team) ? [] : [GroupStep.Replace({ id: group.id, team })],
    })

const abandonedStep =
  (desired: Desired, owned: Owned) =>
  (group: RemoteGroup): ReadonlyArray<GroupStep> => {
    const wanted = desired.groups.map(({ externalId }) => externalId)

    return Option.match(ownerOf(group, Array.difference(owned.groups, wanted)), {
      onNone: () => [],
      onSome: () => [GroupStep.Remove({ id: group.id })],
    })
  }

export const groupSteps = (
  desired: Desired,
  owned: Owned,
  users: ReadonlyArray<RemoteUser>,
  groups: ReadonlyArray<RemoteGroup>,
): ReadonlyArray<GroupStep> => [
  ...desired.groups.map(teamFrom(users)).flatMap(teamStep(groups)),
  ...groups.flatMap(abandonedStep(desired, owned)),
]

const nothing: Outcome = { changes: 0, problems: [] }

const combine = (left: Outcome, right: Outcome): Outcome => ({
  changes: left.changes + right.changes,
  problems: [...left.problems, ...right.problems],
})

const applied = <A>(effect: Effect.Effect<A, ScimFailed>): Effect.Effect<Outcome> =>
  Effect.match(effect, {
    onSuccess: () => ({ changes: 1, problems: [] }),
    onFailure: ({ message }) => ({ changes: 0, problems: [message] }),
  })

const applyUser =
  (session: Session) =>
  (step: UserStep): Effect.Effect<Outcome> =>
    UserStep.$match(step, {
      Create: ({ person }) => applied(session.createUser(person)),
      Replace: ({ id, person }) => applied(session.replaceUser(id, person)),
    })

const applyGroup =
  (session: Session) =>
  (step: GroupStep): Effect.Effect<Outcome> =>
    GroupStep.$match(step, {
      Create: ({ team }) => applied(session.createGroup(team)),
      Replace: ({ id, team }) => applied(session.replaceGroup(id, team)),
      Remove: ({ id }) => applied(session.removeGroup(id)),
    })

export const ownedAfter = (desired: Desired, owned: Owned): Owned => ({
  people: Array.union(
    owned.people,
    desired.people.map(({ externalId }) => externalId),
  ),
  groups: Array.union(
    owned.groups,
    desired.groups.map(({ externalId }) => externalId),
  ),
})

export const provision = Effect.fn("Provisioning.provision")(function* (options: {
  readonly session: Session
  readonly desired: Desired
  readonly owned: Owned
}) {
  const { desired, owned, session } = options
  const before = yield* session.users
  const people = yield* Effect.forEach(userSteps(desired, owned, before), applyUser(session))
  const users = people.length === 0 ? before : yield* session.users
  const groups = yield* session.groups
  const teams = yield* Effect.forEach(
    groupSteps(desired, owned, users, groups),
    applyGroup(session),
  )

  return [...people, ...teams].reduce(combine, nothing)
})
