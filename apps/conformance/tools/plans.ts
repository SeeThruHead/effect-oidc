import { Config, Effect } from "effect"
import * as FapiKeys from "../src/FapiKeys.ts"
import { registrations } from "../src/Fixtures.ts"
import { browser, discoveryUrl, override, resourceUrl } from "./browser.ts"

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

const fapiClient = (name: (typeof FapiKeys.names)[number], keys: FapiKeys.FapiKeys) => ({
  client_id: `fapi-${name}`,
  scope: "openid offline_access",
  jwks: { keys: [keys[name]] },
})

export const configurationFor = Effect.fnUntraced(function* (plan: string) {
  if (!plan.startsWith("fapi2-")) return configuration

  const path = yield* Config.String("FAPI_KEYS")
  const keys = yield* FapiKeys.read(path)

  return {
    ...configuration,
    client: fapiClient("first", keys),
    client2: fapiClient("second", keys),
    resource: { resourceUrl },
  }
})

const fapi = {
  client_auth_type: "private_key_jwt",
  sender_constrain: "dpop",
  openid: "openid_connect",
  fapi_profile: "plain_fapi",
  authorization_request_type: "simple",
  grant_management: "disabled",
}

export const plans: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "fapi2-security-profile-final-test-plan": fapi,
  "fapi2-message-signing-final-test-plan": {
    ...fapi,
    fapi_request_method: "signed_non_repudiation",
    fapi_response_mode: "jarm",
  },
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
