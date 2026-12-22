# How Posel works

## The way of a call

1. The application connects to Posel over TLS and addresses the vendor by the vendor's own `Host`. Only the connection changes, not the URL.
2. Posel proves who calls by a short-lived signed token (`Authorization: Bearer`), such as one a cloud platform issues for a role. The token never goes further.
3. The path and query are accepted in one canonical spelling only, and that spelling goes to the vendor byte for byte.
4. A grant must match the principal, upstream, method, path, query and every field of the body. What no grant names is refused.
5. Suspensions are checked.
6. Posel writes the request anew with a short list of the caller's headers, adds the credential and sends it once. It never repeats a request and never follows a redirect.
7. The answer passes with the credential masked.

## What the application learns

Every answer of Posel has `X-Posel-Result`:

| Result | Meaning | Safe to repeat |
|---|---|---|
| `refused` | Posel did not allow the call | after a change |
| `not-sent` | nothing reached the vendor | yes |
| `maybe-sent` | the vendor may have it, the outcome is unknown | only after a lookup |
| `answered` | the vendor's own answer | decided by the vendor's status |

`X-Posel-Reason` says why. `X-Posel-Call` identifies the call in the log. The application may send its own, 16 to 64 hexadecimal digits and hyphens. A connection that breaks without `X-Posel-Result` counts as `maybe-sent`.

- An answer that breaks off begins with `answered` and its connection breaks before the end. It never looks complete.
- Switch off your HTTP client's own retries for writes. Posel sends a call once, but it cannot know that two calls are one.
- A request that is not valid HTTP gets 400, 417, 431, 501 or 505 from the HTTP server without `X-Posel-Result`. Nothing was sent.
- `identity-unavailable` (503) means that Posel could not read the issuer's keys. The token may be fine.

## Time limits

- `answerTimeout` of an upstream (30 seconds by default) covers the whole way to the vendor's answer: the credential, the connection, the upload and the wait. After that it is the longest silence in the middle of the answer. A stream that keeps going has no limit.
- `callerTimeout` of the bootstrap (30 seconds by default) is how long a caller may take to send its whole request, or to accept a part of the answer.

## Two files

- The **bootstrap** belongs to the operator: ports, certificates, secret stores and the hosts and address ranges that may be called at all. It is read once, at the start.
- The **spec** belongs to the deployer: trusts, principals, upstreams and grants. It names secrets by reference, such as `file://mail` or `aws://app/mail#key`, and never holds a value. An instance takes it from a file named in the bootstrap or, with management on, from the management API.

Unknown fields, modules and secret stores are errors in both. So is everything that two readers could take differently: a key without a value, an empty `in`, `fields` or `allowedHosts`, a `maxBody` or `answerTimeout` of zero, a number in other than plain decimal form, anchors and aliases.

The spec has one canonical form. It is checked, stored and activated in that form, so a restart cannot change what is allowed.

## Secrets

Secrets stay in memory and are read again every `refresh`. A changed one is used without a restart. When the store does not answer, the last value holds for `maxStaleness`. When the store says that the secret is gone or access was withdrawn, its calls end as `not-sent` from that reading on.

The server's own certificate comes from the same stores, and each new connection gets the latest one. If the certificate and the key do not fit together or cannot be read, the last good pair stays in use and the log says so. The CA for management clients has no such fallback: without it nobody is let in.

## Management

Management has its own port and lets in only client certificates of its CA. The certificate is checked again for every request, as no connection is kept. The bootstrap gives roles to the URI in the certificate: `viewer`, `operator` (suspensions, refresh), `deployer` (specs) and `auditor`.

Revisions, suspensions and the audit are in one file. One process can have it open, so a managed Posel is one instance.

- An apply names the revision it was planned against. If another one is active, it fails.
- A rollback applies an old spec as a new revision.
- An apply or a rollback does not cut running calls. An open stream goes on under the rules it started with.
- An apply of the stored revision starts it when it does not run, for example after a start with another bootstrap.
- A suspension needs a target in the spec or one that a running call still uses; a mistyped name is an error.
- A suspension is kept apart from the spec. It survives applies, rollbacks and restarts, and remembers every name and shape its target has had, so edits one after another do not lose it. A principal that takes over an identity of a suspended one is suspended as a whole. When the stored spec does not run, suspensions still hold and can be changed. A stored suspension that this version cannot read keeps Posel from starting, also one that has ended. The version that wrote it can remove it; the only other way is a new state file, without the revisions and the audit of the old one.
- A suspension also cuts running calls. One the vendor may already have ends as `maybe-sent`; an answer that has begun is broken off. It is confirmed when none of those calls can still begin at a vendor, or after 2 seconds. A vendor that answers before it has taken the whole request may get a little more of that one.
- `refresh` fails when any of the secrets could not be read. The last value stays in use.
- `audit` and `revisions` list the newest first, 100 at a time; `--before` continues.

## The end of the process

On SIGTERM Posel takes no new connections and lets running calls finish for `gracePeriod` (20 seconds by default). A call that is still running then, or still being received, ends as `maybe-sent` or `not-sent` with the reason `stopping`. The platform must wait longer than `gracePeriod` plus 5 seconds before it kills the process.

## Limits

- An identity token can be replayed until it expires. `maxLifetime` of the trust bounds that; the default is 10 minutes.
- Masking covers the usual spellings of a credential. A vendor that wants to give the credential away in another form can.
- Compressed answers are refused, because a credential in one could not be masked.
- Bodies are JSON only, up to 64 KiB unless the upstream sets `maxBody`, with at most 10,000 values and names of at most 256 bytes. The whole body is read before the call is sent.
- `Range` is not passed on. A credential the vendor echoes could be read in two halves, and neither would be masked.
- An upstream is recognized by its origin. One apply that changes both its name and its origin leaves a suspension behind.
- A suspended grant does not cover a new grant that allows the same call by another path. Suspend the upstream or the principal for that.
- Applications are served over HTTP/1.1 and TLS 1.3 only. HTTP/1.0 is refused.
