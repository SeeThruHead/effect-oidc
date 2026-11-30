import { registrations } from "../src/Fixtures.ts"
import { browser, discoveryUrl, override } from "./browser.ts"

export const ALIAS = "effect-oidc"

const client = (id: string) => {
  const found = registrations.find((each) => each.id === id)

  return { client_id: found?.id ?? "", client_secret: found?.secret ?? "" }
}

export const configuration = {
  alias: ALIAS,
  description: "effect-oidc",
  server: { discoveryUrl, login_hint: "foo" },
  client: client("first"),
  client2: client("second"),
  client_secret_post: client("posted"),
  browser,
  override,
}

export const plans: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "oidcc-basic-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "static_client",
  },
  "oidcc-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-backchannel-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-frontchannel-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-session-management-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-dynamic-certification-test-plan": { response_type: "code" },
  "oidcc-implicit-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "dynamic_client",
  },
  "oidcc-hybrid-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "dynamic_client",
  },
  "oidcc-config-certification-test-plan": {},
}
