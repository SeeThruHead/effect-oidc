# Endings that overlap with sign-ins

`Endings.lean` models one account: sign-ins that read how often everything has ended before they check anything and start
a session later, endings, and changes of credentials that end everything and then renew the session they came from. It
proves, for every order of these steps:

- a sign-in that began before an ending does not stand after it, whenever it finishes
- a change of credentials in one session ends every other
- the session that made the change stands, if it stood when the change was made

Each step is one read or one compare-and-swap of `packages/provider/src/account/Endings.ts` or `session/Sessions.ts`. The
model exports every interleaving of six scenarios as `endings.json`, and `packages/end-to-end/test/endings.replay.test.ts`
takes the same steps against the real services on every store.

A sign-in that came too late for its request is held before its session starts (`held-sign-in`). To this model that is a
sign-in that finishes later, so an ending or a change of credentials in between drops it.

A grant carries the sign-in of its session, so it stands when that does; that rule is `stand` in `grant/Lifecycle.ts`,
which Z3 proves in `packages/proofs`.

Change the model, run `specs/check.sh`, commit the results. The replay fails when the exports are older than the model.
