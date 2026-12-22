# The Caddy spike

## How a call goes through

1. Caddy's server accepts the connection. The application addresses the vendor by the vendor's own `Host` and connects to Posel.
2. The handler `posel` proves who calls, by a signed token or a client certificate, and drops that proof.
3. It accepts the target in canonical spelling only and finds a grant by principal, upstream, method, path and query. Where a grant judges the body, it reads the body too. What no grant names is refused.
4. Suspensions are checked.
5. Caddy's `reverse_proxy` passes the call to Posel's transport. It writes the request anew with a short list of the caller's headers, adds the credentials, checks suspensions again and sends the request once.
6. The answer passes with credentials masked. A signed answer is verified first.

## What the application learns

Every answer has `X-Posel-Result`:

| Result | Meaning | Safe to repeat |
|---|---|---|
| `refused` | Posel did not allow the call | after a change |
| `not-sent` | nothing reached the vendor | yes |
| `maybe-sent` | the vendor may have it, the outcome is unknown | only after a lookup |
| `answered` | the vendor's own answer | decided by the vendor's status |

`X-Posel-Reason` says why. `X-Posel-Call` identifies the call in the log.

## Management

A controller keeps revisions, suspensions and the audit in one file and serves the management API over mutual TLS. Replicas ask it for news, report what they run and stop when they have had no news for `maxStaleness`.

- An apply names the revision it was planned against. If another one is active, it fails.
- A rollback applies an old spec as a new revision.
- A suspension is kept apart from the spec. No apply or rollback lifts it, not even one that renames the target, its trust or its path parameters. An endpoint is known by its hosts, so one apply that changes both its name and its hosts does leave the suspension. A new grant that allows the same call by another path is not covered; suspend the upstream or the principal for that.
- A suspension also cuts running calls. One the vendor may already have ends as `maybe-sent`; an answer that has begun is broken off.
- An apply, a rollback and a reload do not cut running calls. An open stream goes on under the rules it started with.

## Limits

- Masking covers the usual spellings of a credential. A vendor that wants to give the credential away in another form can.
- At debug level Caddy logs the path and query as the caller sent them, before any credential is added.
- Only the caller's usual headers reach a vendor. Others need `passHeaders`.
- A rule sees fields, not meaning. For SQL and GraphQL it can only name the exact texts.
- A multipart or MIME body passes unread, and the grant must say so (`uncheckedBody`).
- An identity token can be replayed until it expires.
- Compressed answers are refused, because a credential in one could not be masked.
- The client certificate and its key should be fields of one secret. In two secrets a rotation fails closed for a moment.
- Posel's own server certificate is read at the start. A new one needs a reload or a restart.
- The controller is one instance. While it is down, nothing can be changed and replicas run until their limit.
- `posel.auth.meta_graph` asks Graph for an object's type by `metadata=1`. That follows the public documentation and was not tried against the real API.
