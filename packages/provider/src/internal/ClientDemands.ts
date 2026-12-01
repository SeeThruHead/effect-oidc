import { Record } from "effect"
import type { Client } from "../client/Client.ts"
import type { Bound } from "../token/Confirmations.ts"

const steps: Readonly<Record<string, string>> = {
  require_pushed_authorization_requests: "pushed",
  require_signed_request_object: "request_object",
}

const confirmations: Readonly<Record<string, string>> = {
  dpop_bound_access_tokens: "jkt",
  tls_client_certificate_bound_access_tokens: "x5t#S256",
}

const wantedBy = (
  client: Client,
  answers: Readonly<Record<string, string>>,
): ReadonlyArray<string> =>
  Record.values(Record.filter(answers, (_, demand) => client.metadata[demand] === true))

export const hasSteps = (client: Client, installed: ReadonlyArray<string>): boolean =>
  wantedBy(client, steps).every((step) => installed.includes(step))

export const isBoundAsAsked = (client: Client, bound: Bound): boolean =>
  wantedBy(client, confirmations).every((name) => bound[name] !== undefined)
