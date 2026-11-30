const OP = "https://op.test:9443"

const CALLBACK = "*/test/*/callback*"

type Command = ReadonlyArray<string | number>

type Task = {
  readonly task: string
  readonly match: string
  readonly optional?: boolean
  readonly commands?: ReadonlyArray<Command>
}

const login = (first: ReadonlyArray<Command>): Task => ({
  task: "Sign in",
  match: `${OP}/interaction*`,
  optional: true,
  commands: [
    ...first,
    ["text", "name", "username", "foo", "optional"],
    ["text", "name", "password", "bar", "optional"],
    ["click", "id", "sign-in", "optional"],
  ],
})

const consent: Task = {
  task: "Consent",
  match: `${OP}/interaction*`,
  optional: true,
  commands: [["click", "id", "allow", "optional"]],
}

const complete: Task = {
  task: "Verify complete",
  match: CALLBACK,
  commands: [["wait", "id", "submission_complete", 10]],
}

const authorize = (tasks: ReadonlyArray<Task>) => [{ match: `${OP}/authorize*`, tasks }]

const signsIn = authorize([login([]), consent, complete])

const signsInAgain = authorize([
  login([["wait", "xpath", "//*", 10, "Sign in", "update-image-placeholder-optional"]]),
  consent,
  complete,
])

const seesError = authorize([
  {
    task: "Expect an error page",
    match: `${OP}/authorize*`,
    commands: [["wait", "xpath", "//*", 10, "Something went wrong", "update-image-placeholder"]],
  },
])

export const browser = signsIn

export const override = {
  "oidcc-prompt-login": { browser: signsInAgain },
  "oidcc-max-age-1": { browser: signsInAgain },
  "oidcc-ensure-registered-redirect-uri": { browser: seesError },
  "oidcc-ensure-request-object-with-redirect-uri": { browser: seesError },
  "oidcc-ensure-redirect-uri-in-authorization-request": { browser: seesError },
  "oidcc-redirect-uri-query-added": { browser: seesError },
  "oidcc-redirect-uri-query-mismatch": { browser: seesError },
}

export const discoveryUrl = `${OP}/.well-known/openid-configuration`
