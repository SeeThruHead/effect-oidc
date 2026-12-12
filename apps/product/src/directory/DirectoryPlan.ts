import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Array, Data, HashMap, Option, Predicate, Schema } from "effect"
import type { Group, GroupName } from "../groups/Groups.ts"
import { GroupId, type Profile, type User } from "../users/User.ts"

export const DirectoryId = Schema.NonEmptyString.pipe(Schema.brand("DirectoryId"))
export type DirectoryId = typeof DirectoryId.Type

export const PersonLink = Schema.Struct({
  directory: DirectoryId,
  account: AccountId,
  isAway: Schema.Boolean,
})
export type PersonLink = typeof PersonLink.Type

export const GroupLink = Schema.Struct({ directory: DirectoryId, group: GroupId })
export type GroupLink = typeof GroupLink.Type

export type DirectoryPerson = {
  readonly id: DirectoryId
  readonly details: Pick<Profile, "email" | "emailVerified" | "firstName" | "lastName" | "username">
  readonly groups: ReadonlyArray<DirectoryId>
  readonly isAdmin: Option.Option<boolean>
}

export type DirectoryGroup = { readonly id: DirectoryId; readonly name: GroupName }

export type Snapshot = {
  readonly people: ReadonlyArray<DirectoryPerson>
  readonly groups: ReadonlyArray<DirectoryGroup>
  readonly notes: ReadonlyArray<string>
}

export type Here = {
  readonly users: ReadonlyArray<User>
  readonly groups: ReadonlyArray<Group>
  readonly people: ReadonlyArray<PersonLink>
  readonly groupLinks: ReadonlyArray<GroupLink>
}

export type Step = Data.TaggedEnum<{
  AddGroup: { readonly group: DirectoryGroup }
  RenameGroup: { readonly group: Group; readonly name: GroupName }
  AddPerson: { readonly person: DirectoryPerson }
  UpdatePerson: { readonly person: DirectoryPerson; readonly user: User }
  DisablePerson: { readonly user: User; readonly link: PersonLink }
}>

export const Step = Data.taggedEnum<Step>()

export type StepOf<Tag extends Step["_tag"]> = Data.TaggedEnum.Value<Step, Tag>

const isUpdate = Step.$is("UpdatePerson")

const changesSomeone = Predicate.or(Step.$is("DisablePerson"), isUpdate)

export type Plan = { readonly steps: ReadonlyArray<Step>; readonly notes: ReadonlyArray<string> }

type Decided = { readonly steps: ReadonlyArray<Step>; readonly notes: ReadonlyArray<string> }

const nothing: Decided = { steps: [], notes: [] }

const doing = (step: Step): Decided => ({ steps: [step], notes: [] })

const noting = (note: string): Decided => ({ steps: [], notes: [note] })

export const combine = (left: Decided, right: Decided): Decided => ({
  steps: [...left.steps, ...right.steps],
  notes: [...left.notes, ...right.notes],
})

const all = (each: ReadonlyArray<Decided>): Decided => Array.reduce(each, nothing, combine)

const userOf = (here: Here, id: DirectoryId): Option.Option<User> =>
  Array.findFirst(here.people, ({ directory }) => directory === id).pipe(
    Option.flatMap(({ account }) => Array.findFirst(here.users, (user) => user.id === account)),
  )

export const groupOf = (here: Here, id: DirectoryId): Option.Option<Group> =>
  Array.findFirst(here.groupLinks, ({ directory }) => directory === id).pipe(
    Option.flatMap((link) => Array.findFirst(here.groups, (group) => group.id === link.group)),
  )

const groupStep =
  (here: Here) =>
  (group: DirectoryGroup): Decided =>
    Option.match(groupOf(here, group.id), {
      onNone: () =>
        here.groups.some(({ name }) => name === group.name)
          ? noting(`group ${group.name} is left alone: a local group has that name`)
          : doing(Step.AddGroup({ group })),
      onSome: (known) =>
        known.name === group.name
          ? nothing
          : doing(Step.RenameGroup({ group: known, name: group.name })),
    })

const clashes = (
  user: Pick<Profile, "email" | "username">,
  details: DirectoryPerson["details"],
): boolean => {
  if (user.username === details.username) return true
  if (user.email === undefined) return false

  return user.email.toLowerCase() === details.email?.toLowerCase()
}

const isLocalName = (here: Here, { details }: DirectoryPerson): boolean =>
  here.users.some((user) => clashes(user, details))

export const groupsFor = (
  here: Here,
  user: Pick<User, "groups">,
  person: DirectoryPerson,
): ReadonlyArray<GroupId> => {
  const managed = here.groupLinks.map(({ group }) => group)
  const given = Array.getSomes(person.groups.map((id) => groupOf(here, id))).map(({ id }) => id)
  const local = user.groups.filter((id) => !managed.includes(id))

  return Array.dedupe([...local, ...given])
}

const isAway = (here: Here, user: User): boolean =>
  here.people.some((link) => link.account === user.id && link.isAway)

export const profileFor = (here: Here, user: User, person: DirectoryPerson): Profile => {
  const { details } = person
  const wasVerified = user.emailVerified && user.email === details.email

  return {
    ...details,
    emailVerified: details.emailVerified || wasVerified,
    claims: user.claims,
    admin: Option.getOrElse(person.isAdmin, () => user.admin),
    disabled: user.disabled && !isAway(here, user),
    groups: groupsFor(here, user, person),
  }
}

const fieldsOf = (profile: Profile): string =>
  [
    profile.username,
    profile.email ?? "",
    profile.emailVerified,
    profile.firstName,
    profile.lastName,
    profile.admin,
    profile.disabled,
    ...profile.groups.toSorted(),
  ].join("\n")

const isUnchanged = (here: Here, user: User, person: DirectoryPerson): boolean =>
  fieldsOf(user) === fieldsOf(profileFor(here, user, person))

const personStep =
  (here: Here) =>
  (person: DirectoryPerson): Decided =>
    Option.match(userOf(here, person.id), {
      onNone: () =>
        isLocalName(here, person)
          ? noting(
              `${person.details.username} is left alone: a local account has that username or email`,
            )
          : doing(Step.AddPerson({ person })),
      onSome: (user) =>
        isUnchanged(here, user, person) ? nothing : doing(Step.UpdatePerson({ person, user })),
    })

const missingStep =
  (here: Here, present: HashMap.HashMap<DirectoryId, DirectoryPerson>) =>
  (link: PersonLink): Decided => {
    if (link.isAway || HashMap.has(present, link.directory)) return nothing

    return Option.match(userOf(here, link.directory), {
      onNone: () => nothing,
      onSome: (user) => doing(Step.DisablePerson({ user, link })),
    })
  }

const isWorkingAdmin = ({ admin, disabled }: Pick<Profile, "admin" | "disabled">): boolean =>
  admin && !disabled

const keepsAdmin = (here: Here, step: Step): boolean =>
  isUpdate(step) && isWorkingAdmin(profileFor(here, step.user, step.person))

const losesAdmin =
  (here: Here) =>
  (step: Step): boolean => {
    if (!changesSomeone(step)) return false

    return isWorkingAdmin(step.user) && !keepsAdmin(here, step)
  }

const guarded = (here: Here, { notes, steps }: Decided): Plan => {
  const losing = steps.filter(losesAdmin(here))
  const admins = here.users.filter(isWorkingAdmin)
  if (losing.length === 0 || losing.length < admins.length) return { notes, steps }

  return {
    steps: steps.filter((step) => !losing.includes(step)),
    notes: [...notes, "no admin is changed: it would leave nobody in charge"],
  }
}

export const isSuspicious = (here: Here, { people }: Snapshot): boolean =>
  people.length === 0 && here.people.some((link) => !link.isAway)

export const plan = (here: Here, snapshot: Snapshot): Plan => {
  const present = HashMap.fromIterable(
    snapshot.people.map((person) => [person.id, person] as const),
  )
  const decided = all([
    { steps: [], notes: snapshot.notes },
    ...snapshot.groups.map(groupStep(here)),
    ...snapshot.people.map(personStep(here)),
    ...here.people.map(missingStep(here, present)),
  ])

  return guarded(here, decided)
}

export const stepText = Step.$match({
  AddGroup: ({ group }) => `add the group ${group.name}`,
  RenameGroup: ({ group, name }) => `rename the group ${group.name} to ${name}`,
  AddPerson: ({ person }) => `add ${person.details.username}`,
  UpdatePerson: ({ user }) => `update ${user.username}`,
  DisablePerson: ({ user }) => `disable ${user.username}, who is no longer in the directory`,
})
