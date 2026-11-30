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
  login([["wait", "xpath", "//*", 10, "[Ss]ign in", "update-image-placeholder-optional"]]),
  consent,
  complete,
])

const declines = authorize([
  {
    task: "Decline",
    match: `${OP}/interaction*`,
    commands: [["click", "xpath", "//button[text()='Cancel']"]],
  },
  complete,
])

const opensTwice = [
  {
    match: `${OP}/authorize*`,
    "match-limit": 1,
    tasks: [
      {
        task: "Only look at the sign-in page",
        match: `${OP}/interaction*`,
        commands: [["wait", "id", "sign-in", 10]],
      },
    ],
  },
  ...signsIn,
]

const seesError = authorize([
  {
    task: "Expect an error page",
    match: `${OP}/authorize*`,
    commands: [["wait", "xpath", "//*", 10, "Something went wrong", "update-image-placeholder"]],
  },
])

const seesSignIn = authorize([
  {
    task: "Expect the sign-in page",
    match: `${OP}/interaction*`,
    commands: [["wait", "xpath", "//*", 10, "Sign in", "update-image-placeholder"]],
  },
])

const endSession = (tasks: ReadonlyArray<Task>) => [{ match: `${OP}/end-session*`, tasks }]

const returns: Task = { task: "Return to the app", match: "*/test/*/post_logout_redirect*" }

const signsOut = endSession([
  {
    task: "Signed out page with frames",
    match: `${OP}/end-session*`,
    optional: true,
    commands: [["wait", "contains", "post_logout_redirect", 10]],
  },
  returns,
])

const seesLogoutError = [
  ...signsIn,
  ...endSession([
    {
      task: "Expect an error page",
      match: `${OP}/end-session*`,
      commands: [["wait", "xpath", "//*", 10, "Something went wrong", "update-image-placeholder"]],
    },
  ]),
]

const confirmsLogout = [
  ...signsIn,
  ...endSession([
    { task: "Confirm", match: `${OP}/logout/*`, commands: [["click", "id", "sign-out"]] },
    {
      task: "Expect the signed out page",
      match: `${OP}/logout/*`,
      commands: [["wait", "xpath", "//*", 10, "You are signed out", "update-image-placeholder"]],
    },
  ]),
]

const signsOutInPlace = [
  ...signsIn,
  ...endSession([
    {
      task: "Expect the signed out page",
      match: `${OP}/end-session*`,
      commands: [["wait", "xpath", "//*", 10, "You are signed out", "update-image-placeholder"]],
    },
  ]),
]

const checksSession = [
  {
    match: "*session_verify*",
    tasks: [
      {
        task: "Session check page",
        match: "*session_verify*",
        commands: [["wait", "contains", "session_result", 10]],
      },
      { task: "Session result", match: "*session_result*" },
    ],
  },
]

export const browser = [...signsIn, ...signsOut, ...checksSession]

export const override = {
  ...Object.fromEntries(
    [
      "bad-post-logout-redirect-uri",
      "query-added-to-post-logout-redirect-uri",
      "modified-id-token-hint",
      "no-id-token-hint",
      "bad-id-token-hint",
    ].map((name) => [`oidcc-rp-initiated-logout-${name}`, { browser: seesLogoutError }]),
  ),
  ...Object.fromEntries(
    ["no-params", "only-state"].map((name) => [
      `oidcc-rp-initiated-logout-${name}`,
      { browser: confirmsLogout },
    ]),
  ),
  "oidcc-rp-initiated-logout-no-post-logout-redirect-uri": { browser: signsOutInPlace },
  ...Object.fromEntries(
    ["logo", "policy", "tos"].map((name) => [
      `oidcc-registration-${name}-uri`,
      { browser: seesSignIn },
    ]),
  ),
  ...Object.fromEntries(
    ["fapi2-security-profile-final", "fapi2-message-signing-final"].flatMap((profile) => [
      [`${profile}-user-rejects-authentication`, { browser: declines }],
      [
        `${profile}-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`,
        { browser: opensTwice },
      ],
    ]),
  ),
  "oidcc-prompt-login": { browser: signsInAgain },
  "oidcc-max-age-1": { browser: signsInAgain },
  "oidcc-ensure-registered-redirect-uri": { browser: seesError },
  "oidcc-ensure-request-object-with-redirect-uri": { browser: seesError },
  "oidcc-ensure-redirect-uri-in-authorization-request": { browser: seesError },
  "oidcc-redirect-uri-query-added": { browser: seesError },
  "oidcc-redirect-uri-query-mismatch": { browser: seesError },
}

export const resourceUrl = `${OP}/userinfo`

export const discoveryUrl = `${OP}/.well-known/openid-configuration`
