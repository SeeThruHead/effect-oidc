# A held sign-in that overlaps with what ends it

`Held.lean` models the one place where a browser's late sign-in is held, and any number of requests that look at it, take
it and confirm the session they started from it, while the browser signs out, holds a newer one, or everything of the
account ends. It proves, for every order of these steps:

- each held sign-in is taken at most once, and a request takes only the one it looked at
- after a sign-out none is taken and no session is started from one, and the session that one had started is ended
- none that was held before an ending of the account stands after it

Each step is one read or one compare-and-swap of `packages/provider/src/held-sign-in/HeldSignIn.ts`, or of the session it
starts. What may be taken by which request is `HeldPolicy`, which Z3 proves in `packages/proofs`.

The model exports every interleaving of six scenarios as `held.json`, and `packages/end-to-end/test/held.replay.test.ts`
takes the same steps against the real services on every store.

Change the model, run `specs/check.sh`, commit the results. The replay fails when the exports are older than the model.
