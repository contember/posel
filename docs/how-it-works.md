# How Posel works

## The way of a call

1. The application connects to Posel over TLS and addresses the vendor by the vendor's own `Host`. Only the connection changes, not the URL.
2. Posel proves who calls by a short-lived signed token (`Authorization: Bearer`), such as one a cloud platform issues for a role. The token never goes further.
3. The path and query are accepted in one canonical spelling only, and that spelling goes to the vendor byte for byte.
4. A grant must match the principal, upstream, method, path, query and every field of the body. What no grant names is refused.
5. Suspensions are checked.
6. Posel writes the request anew with a short list of the caller's headers, adds the credential and sends it once. It never repeats a request and never follows a redirect.
7. The answer passes with the credential masked: the status, a short list of headers and the body, if it is JSON or of a type that the upstream names.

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
- `answered` with the reason `answer-withheld` means that the vendor sent a body of another type, such as an error page in HTML. The status is the vendor's, the body is empty.
- A result speaks about one attempt. A `refused` or `not-sent` that follows a `maybe-sent` of the same operation does not mean that the operation did not happen. Where a grant has a daily limit, Posel knows its operations and says `already-sent` instead.
- Switch off your HTTP client's own retries for writes. Posel sends a call once, but it cannot know that two calls are one.
- A request that is not valid HTTP gets 400, 417, 431, 501 or 505 from the HTTP server without `X-Posel-Result`. Nothing was sent.
- `client-certificate` means that the vendor ended the TLS handshake by an alert that servers use to refuse a [client certificate](#client-certificate); a handshake without a common cipher can end the same way. It is `not-sent` when the vendor refused it before the request went out, otherwise `maybe-sent`.
- `identity-unavailable` (503) means that Posel could not read the issuer's keys. The token may be fine.

## Time limits

- `answerTimeout` of an upstream (30 seconds by default) covers the whole way to the vendor's answer: the credential, the connection, the upload and the wait. After that it is the longest silence in the middle of the answer. A stream that keeps going has no limit. An answer that Posel must verify has to be here whole within the limit. Keep the limit below the application's own, so the application gets Posel's result and not its own timeout.
- `callerTimeout` of the bootstrap (30 seconds by default) is how long a caller may take to send its whole request, or to accept a part of the answer.

## Limits of calls

An upstream can bound how many calls go out, so that a fault in one application does not use up what the vendor allows:

```yaml
calls: {atOnce: 10, perMinute: 300}
```

A call over a limit is `refused` with status 429 and the reason `calls-at-once` or `calls-per-minute`. It is not queued. `perMinute` holds for any 60 seconds. A call counts once it is allowed, also when it then fails before it is sent. One that ends as `refused` after all, for example over a daily limit, gives its place in the minute back. A limit that is added while calls run counts those for `atOnce`; `perMinute` counts from then on. The counts belong to the origin, so a new revision does not start them anew, and a restart does. Each instance counts alone: with two of them the vendor may get twice as many.

## Two files

- The **bootstrap** belongs to the operator: ports, certificates, secret stores and the hosts and address ranges that may be called at all. It is read once, at the start.
- The **spec** belongs to the deployer: trusts, principals, upstreams and grants. It names secrets by reference, such as `file://mail` or `aws://app/mail#key`, and never holds a value. An instance takes it from a file named in the bootstrap or, with management on, from the management API. With `management.spec` it does both: the file is applied at the start, as a revision of its own unless it is already the active one, and the API then only shows and plans. When instances start with different files, the last one to start wins. An instance stores its file only once it has its certificates and all its ports, so one that cannot serve does not change the rules of the others. One that ends later may have: start the previous version again to put its file back in force.

Unknown fields, modules and secret stores are errors in both. So is everything that two readers could take differently: a key without a value, an empty `in`, `fields` or `allowedHosts`, a `maxBody` or `answerTimeout` of zero, a number in other than plain decimal form, anchors and aliases.

The spec has one canonical form. It is checked, stored and activated in that form, so a restart cannot change what is allowed.

## Secrets

Secrets stay in memory and are read again every `refresh`. A changed one is used without a restart. When the store does not answer, the last value holds for `maxStaleness`. When the store says that the secret is gone or access was withdrawn, its calls end as `not-sent` from that reading on.

The server's own certificate comes from the same stores, and each new connection gets the latest one. If the certificate and the key do not fit together or cannot be read, the last good pair stays in use and the log says so. The CA for management clients has no such fallback: without it nobody is let in.

## Management

Management has its own port and lets in client certificates of its CA, and applications by a token, [below](#the-state-of-all-integrations). The certificate is checked again for every request, as no connection is kept. The bootstrap gives roles to the URI in the certificate: `viewer`, `operator` (suspensions, refresh), `deployer` (specs) and `auditor`. Applications have the roles `viewer` and `suspender`.

Revisions, suspensions, the audit and the totals of daily limits are in one place, the `state`. It is a file for one instance, or a DynamoDB table for several.

- An apply names the revision it was planned against. If another one is active, it fails.
- A rollback applies an old spec as a new revision.
- An apply or a rollback does not cut running calls. An open stream goes on under the rules it started with.
- An apply of the stored revision starts it when it does not run, for example after a start with another bootstrap.
- A suspension needs a target in the spec or one that a running call still uses; a mistyped name is an error.
- A suspension is kept apart from the spec. It survives applies, rollbacks and restarts, and remembers every name and shape its target has had, so edits one after another do not lose it. A principal that takes over an identity of a suspended one is suspended as a whole. When the stored spec does not run, suspensions still hold and can be changed. A stored suspension that this version cannot read keeps Posel from starting, also one that has ended. The version that wrote it can remove it; the only other way is a new state file, without the revisions and the audit of the old one.
- A suspension also cuts running calls. One the vendor may already have ends as `maybe-sent`; an answer that has begun is broken off. It is confirmed when none of those calls can still begin at a vendor, or after 2 seconds. A vendor that answers before it has taken the whole request may get a little more of that one.
- `refresh` fails when any of the secrets could not be read. The last value stays in use as [Secrets](#secrets) says.
- `audit` and `revisions` list the newest first, 100 at a time; `--before` continues.

## The state of all integrations

`GET /v1/integrations` of the management API, or `posel integrations`, says about each upstream of the running spec what a page for operators needs:

```json
{
  "asOf": "2026-03-01T10:00:00Z", "revision": 7,
  "instances": [{"binary": "3f2a…", "revision": 7, "seen": "2026-03-01T09:59:58Z"}],
  "integrations": [{
    "upstream": "shop", "origin": "https://shop.example.com",
    "state": "partly-suspended",
    "suspensions": [{"id": "k3v…", "kind": "grant", "target": "refund", "reason": "incident", "by": "spiffe://example.org/people/alice", "at": "2026-03-01T09:40:00Z", "expires": null, "stated": null}],
    "credentials": "ok", "credentialExpires": null,
    "calls": {
      "since": "2026-03-01T09:05:00Z", "answered": 120, "vendorErrors": 3, "refused": 1, "notSent": 0, "maybeSent": 1,
      "lastAnswered": "2026-03-01T09:59:51Z",
      "lastFailure": {"at": "2026-03-01T09:41:12Z", "result": "refused", "reason": "suspended", "call": "8a1c…"}
    },
    "grants": [{
      "name": "refund", "principal": "web", "method": "POST", "path": "/orders/{id}/refunds", "suspended": true,
      "daily": {"day": "2026-03-01", "max": 5000000, "totals": [{"by": {"merchantNumber": "7"}, "taken": 125000}], "unknown": 1, "previous": {"day": "2026-02-28", "unknown": 0}}
    }]
  }]
}
```

- `state` is `suspended` when no grant lets a call through, `partly-suspended` when only some do, otherwise `open`, also when no grant uses the upstream. A suspended principal counts at every upstream it has a grant for. `suspensions` lists each stop that has a part in it. `stated` is what an application said when it made one, [below](#suspensions-by-an-application).
- `credentials` says whether the secrets can be read, not whether the vendor takes them. It is `ok`, `stale` when the last value still holds and cannot be read again, or `missing`: then no call is sent. It is what the asked instance has. A secret that can be read and not used, such as a key with a line end inside or a wrong password, is `ok` here; `notSent`, `vendorErrors` and `lastFailure` show it. `credentialExpires` is always null so far.
- `calls` covers about the last hour. The counts are of the instances that live now, and all of these have counted from `since` on: a restart starts one anew, and with `state` in a file there is one. `vendorErrors` are those of the answered that came with the status 400 or higher; a lookup that finds nothing is there too. `lastAnswered` and `lastFailure` may be older than the hour, up to the last restart. `call` finds the failure in the log. A call without a valid proof of who sends it counts as `refused` and is not shown as `lastFailure`, as anybody who reaches the port can make one. A call for an unknown host belongs to no upstream and is only in the log.
- `daily` is null for a grant without a limit. `totals` has one line for each `by` that took something on that day. Grants with the same limit for several callers, or with one shared `total`, show the same total and the same `unknown`. `unknown` counts the calls of `day` that somebody must look up at the vendor, and `previous` those of the day before. For older days ask `posel limits`. The numbers may be 5 seconds old, as all who ask share one reading of the day.
- `instances` are those that have told about their calls within the last 30 seconds, the asked one first. The calls of one that cannot do so are missing, and its log says why.

An application can show this to its own users. It signs in with the token of its platform, as it does for calls:

```yaml
management:
  identity: {module: token, issuer: https://issuer.example.com, audience: posel-manage, keys: https://issuer.example.com/jwks.json}
  callers: {"arn:aws:iam::123456789012:role/app-web": [viewer]}
```

- Give it an `audience` of its own. With the one for calls, a token on its way to a vendor would open this port too.
- An application can be a `viewer` and a `suspender`, [below](#suspensions-by-an-application). It cannot have the other roles: the API records who made a change, and a token names a program and not a person.
- A viewer reads the spec, the suspensions and the values that `by` and `once` keep as well. Everything that runs under the role can ask for the token, so give the role to nothing that must not read them.
- With `identity` set, a connection without a certificate gets as far as the check of its token. Without it the TLS handshake refuses it.
- Each request reads the state, and with daily limits also the day's operations. Ask every ten seconds at most and keep the answer for all who look. A reading of a day takes as many reads from the table as the day has operations, at most one reading at a time and one in 5 seconds for each instance and day. One answer reads each day once, so with a slow table or many operations it takes the time of two such readings, and its numbers can be as old as that.

## Suspensions by an application

An application whose operators should stop an integration without a certificate gets the role `suspender` beside `viewer`:

```yaml
  callers: {"arn:aws:iam::123456789012:role/app-web": [viewer, suspender]}
```

```
POST /v1/integrations/shop/suspend
{"reason": "vendor outage", "for": "2h", "stated": {"operation": "7d0c…", "operator": {"id": "u-17", "name": "Alice Example"}}}

POST /v1/suspensions/k3v…/resume
{"stated": {"operation": "91fe…", "operator": {"id": "u-17", "name": "Alice Example"}}}
```

- It stops a whole upstream, for a time or, without `for`, until it is ended. It cannot stop a principal or a single grant.
- It ends only the suspensions that the same application made. One that a person made with a certificate stays, so a program in wrong hands cannot lift a stop against it. A person who wants a stop to hold makes their own, also when the application has stopped the upstream already. An operator can end any.
- `stated` is required, each text with up to 200 bytes. `operation` is the application's own number of the change: with it, its records can be compared with the audit.
- **The operator's name is stated by the application, not proven.** The audit has the proven application as `actor` and the rest under `stated`. Whoever controls the application can suspend, end its suspensions and state any name.
- Each change is a line in the log, `an application changed a suspension`, with `action`, `target`, `suspension`, `expires`, `actor` and `result`. `result` is `unknown` when the state did not answer and the change may have been made. The line has no reason and no operator. Set an alarm on it, in a place the application cannot reach. A `logLevel` that would hide it is refused at the start. A process that dies right after a change leaves it in the audit alone.
- A suspension that reaches its end lifts itself without a line of its own.
- All applications together can hold 20 suspensions; one more is refused with the status 409. All suspensions are one record of the state, and it must have room for those of people.
- Each instance handles one change by an application at a time, or one request that it refuses for a missing role, as that is written to the audit too. Another one meanwhile gets the status 429, changes nothing and leaves no record. So a person's stop has about one of them ahead in each instance, and may be made anew when another instance was faster.
- When the answer does not come, the suspension may be in force. Ask for the state before you repeat it; a repeated one is a second suspension.
- v0.3.0 and older do not start with a suspension made by an application in the state. Give the role only when all instances run a newer version. Before a return to an older one, take the role away and end those suspensions with `posel resume`, which removes them at once. One that has run out by itself stays stored until the next change of any suspension, so make one and end it.

## Several instances

Instances that name the same DynamoDB table act as one. A change made at any of them is stored in one transaction with its audit record, and is refused or made anew when another instance was faster. Each looks for the changes of the others every `refresh` of the state, 5 seconds by default.

```yaml
state: {dynamodb: {table: posel, region: eu-central-1}, refresh: 5s}
```

- A suspension holds at once at the instance that took it. The others cut their calls when they next look. A call with a daily limit is the exception: the reservation is refused anywhere as soon as the suspension is stored.
- In the same way, another instance judges calls by the revision before until it has looked. `refresh` is the pause between two looks. A look takes the time of a few reads, and it waits for a change that this instance is just making, for 10 seconds at most.
- An instance reads the suspensions first, so they arrive also when the revision cannot be read.
- An instance that cannot run a new revision, such as an older binary during an upgrade, goes on with the last one it could and logs an error. One that starts then takes no traffic.
- Without the table an instance goes on under the last rules and suspensions it knows, however old, and logs an error every minute with their age. Calls with a daily limit are not sent. If one instance alone loses the table, it does not learn of a suspension, so watch for that error.
- Without the table nobody can suspend anything either, not even at the instance they talk to. To stop a vendor then, end the instances or withdraw its secret.
- The clocks of the instances must agree within a few seconds. They decide the day of a limit and the end of a suspension. If they are 30 seconds apart, a living instance looks silent, and the next point no longer protects its calls. Posel does not notice that.
- Each instance writes every 5 seconds that it lives. How a call without an `outcome` ended may be known to the instance that sent it, so nobody can release its amount before that instance has been silent for 30 seconds. A silent one may only be cut off from the table: look at it before you release anything. The instance that made the reservation can release it at once when it no longer runs the call, so when a release is refused as still running, ask the other living instances too.

The table has a string partition key `pk` and a string sort key `sk`. A call with a daily limit that came to nothing leaves a small record with `expires`, a time in Unix seconds a day ahead, for the table's time to live. So do the two records that each start of an instance leaves: its sign of life, and what it tells the others about its calls, about 300 bytes for each upstream every 5 seconds. Without that setting they stay for good, and each request for the state of all integrations reads them. Posel needs the actions `GetItem`, `Query`, `PutItem`, `UpdateItem` and `ConditionCheckItem` on it. Turn on point-in-time recovery and deletion protection; what a restore forgets is the same as with an old copy of the file, below. End all instances before a restore and start them after it: a running one takes over the older suspensions at its next look, but it knows a revision by its number and may not notice that its content is another one. Suspensions made since the copy are gone, and so is the audit of them. Write down what `posel suspensions` lists before the restore, and make the missing ones again.

What the table bounds:

- A record has at most 400 KB. A spec is one record, and so are all suspensions together with the names their targets have had. A change over that fails and nothing of it is stored.
- Each reservation looks at the record of the suspensions, and so does each suspension. Two at the same moment can get in each other's way, whatever their grants; one of them is then made again, for 5 seconds at most. How many a second that allows is not measured. Expect a few and not hundreds.
- `posel limits` reads the operations of a day one after another. At 5 ms for each, 6,000 operations take the 30 seconds that the command waits.
- It reads the totals first. An operation that ends meanwhile can be in one and not in the other; ask again.
- At its end an instance has 5 seconds to write down how calls ended. At 25 ms for each, that is about 200 of the 500 that may wait after an outage. The log names the rest as lost.

## Daily limits

A grant can bound the sum of an amount over one day:

```yaml
daily: {amount: amount, max: 5000000, once: [messageId], by: [merchantNumber], timeZone: Europe/Prague}
```

`amount` is the field with a whole number, such as minor units. `once` names the fields that identify one operation, together with the parameters in the path. When the body has no such field, `once: [X-Posel-Operation]` takes the application's own name for the operation from that header; it has 8 to 128 characters and the vendor never sees it. `by` splits the total, for example by merchant. They are compared as text, so `7` and `07` are two values; a `pattern` should let only one spelling through. The day starts at midnight in `timeZone`, UTC when it is absent.

`X-Posel-Operation` can stand in `once` only. All callers of the vendor share its names: if two applications call their refunds of one order `refund-0001`, the second is taken for a repeated one. So put something of the application's own into the name. A call that sends the header to a grant that does not use it is refused as `operation-unused`, as nothing would hold back a second one.

The values of `once` and `by` and the parameters in the path are kept in the state, and `posel limits` shows them to every viewer. Together with their names they may have 16 KiB; a call over that is refused as `operation-too-large`.

Store the identity of an operation before its first attempt and use the same one for every retry. A retry under a new one is a new operation: it goes out at once, and Posel cannot tell that the money was meant once.

The limit is a plain number. If the body does not name the currency, Posel adds up different ones, so give each currency a merchant number or a grant of its own.

Each operation of the vendor has a total of its own. `total: refunds` in several grants of one upstream gives them one together, for a vendor that returns money in more than one way. The amounts must be in the same unit, which Posel cannot see. The same `max`, `by` and `timeZone` must be in all of them, and a name that only one grant has is an error. A grant without the name keeps its own total, also when it allows the same operation to another caller. What identifies an operation does not change by it, so each still goes out once.

The amount is reserved after the request is signed and before it is sent. One transaction checks that no suspension has changed since the call was judged, that the operation is new and that the total stays within `max`.

| What happened | The amount | The same operation again |
|---|---|---|
| nothing was sent | returned | is sent |
| the vendor proved that it refused | returned | is sent; a vendor that accepts an identity only once will refuse it |
| the vendor said that it carried it out: by a status of 2xx, or by what a module verified in the answer | stays | `maybe-sent`, `already-sent` |
| the outcome is unknown: a timeout, a cut, an answer that cannot be verified, a crash of Posel | stays | `maybe-sent`, `already-sent` |
| an operator released it | returned | `maybe-sent`, `already-sent` |

A repeated operation is not sent again, whatever its amount. It is not reported as `refused`, not even while a suspension stops it, because an earlier attempt may have reached the vendor. For that Posel reads the body also when the call is suspended; without a daily limit a suspended call is refused at once. Look the payment up instead. Only a repeated call that no grant with this limit allows any more is `refused`, as Posel no longer knows what identifies it.

The total belongs to the vendor's operation, not to the names in the spec. Renaming a grant or an upstream, a new revision and a restart do not start it anew. Changing `amount`, `once`, `by`, `timeZone`, the path or the origin may, and the plan says so for the fields of `daily`. Another order of the names is a change too: in `by` it makes another total, and in `once` or `by` it makes Posel forget which operations it has sent. Adding, changing or removing `total` moves the grant to another total and keeps the memory of what was sent. The other total starts from zero, or from what it has if that day already used it. What the grant sent before stays in the old one, where `GET /v1/integrations` no longer shows it for this grant, so do it right after midnight. `posel limits` shows both.

`posel limits <day>` shows each reservation with its attempt and its `outcome`: `done`, `not-done` or `unknown`. It has none while the call runs, while the state could not be written, and for good when Posel died in the middle of the call. An operator who has seen at the vendor that an unknown one did not happen takes its amount out of the total. The audit keeps who did it and why:

```bash
posel limits 2026-03-01
posel release <id> <attempt> --reason "not in the vendor's portal"
```

A release is refused when the vendor confirmed the operation, when its call may still be running, and when the attempt is not the one that holds the amount now. Posel refuses it for as long as it runs the call itself. A call of a process that has died can be released once its time limits have passed. Nobody knows how that one ended, and the vendor may show it late, so release it only on the vendor's clear word that it did not happen.

When the state cannot take how a call ended, Posel keeps the outcome and writes it again until that succeeds, at the latest at its own end. `posel status` counts those as `unwrittenOutcomes`. Until then the amount stays, a release is refused and the operation ends as `already-sent`, also one that was never sent. Posel keeps at most 500 calls with a daily limit that run or wait like this. Over that, further ones are not sent and end as `maybe-sent`, `state-unavailable`. If the process dies before that, the operation stays blocked: after a look at the vendor, release the amount and give the operation a new identity.

The vendor's proof of a refusal is what a module can verify, or a status the upstream lists in `refusals`, such as `[400, 404, 422, 429]`. List only those by which this vendor's API says that nothing was done. A 408 and 5xx are not accepted there. Where a module verifies the answer, `refusals` do not count: a status is not signed.

A suspension is ended with `posel resume <id>`; `posel suspensions` lists them. The audit has that too.

When the state cannot be read or written, calls with a daily limit are not sent and end as `maybe-sent`, `state-unavailable`: nobody can say whether there was an earlier attempt. Repeat them later under the same identity. Other calls go on under the suspensions Posel already knows. `explain` does not look at the day's total. Reservations are never deleted.

The state holds the totals and the operations that were sent. A damaged record of one ends its call like a state that cannot be read, never as a free operation or a limit that is used up. With a file, Posel does not start when a total is damaged or is not the sum of its reservations. It cannot tell that a state is an old copy or a new one: with those, today's total and the sent operations since the copy are forgotten. Stop the grants with a limit before you restore one, and check the day at the vendor. A start with an empty state logs a warning.

## GP webpay

`body: {module: gpwebpay}` reads an unsigned SOAP envelope of `processRefund`, `getPaymentStatus` or `getPaymentDetail` into fields that a grant judges. `auth: [{module: gpwebpay, …}]` then writes a new envelope from exactly those fields and signs it with the key of the merchant it names. The application's own XML never reaches the gateway. The amount must be a whole number. An envelope that already has a signature is refused.

Only an answer that the gateway signed for the same `messageId` is passed on, written anew from the signed fields and with the gateway's signature. Anything else ends as `maybe-sent`, `answer-unverified`. A signed fault with a code that means "not carried out" returns the amount to the day's total, and its text says "refused by the gateway". Any other signed fault, such as 1000 (technical problem) or 80 (repeated `messageId`), leaves the outcome open: the amount stays, and the application must look the payment up before it tries again.

Without the gateway's certificate nothing is sent, as no answer could be verified. The gateway changes it from time to time. Put the new one into the same secret beside the old one, as a second PEM block, and remove the old one after the change.

- The gateway asks for a `messageId` of its own for each operation. Make it before the first attempt, store it with the refund and reuse it.
- A refund that the gateway refused needs a new `messageId`. In its test environment it answers 80 to the old one, and then the amount stays until an operator releases it.
- A refund does not name its currency. The amount counts in the one the payment was made in, so a merchant number should have one currency, or limits set for the strongest.

See `examples/gpwebpay.yaml`.

## Keys that do not change

- `{module: bearer, token: "file://mail"}` sends `Authorization: Bearer`.
- `{module: header, name: X-Api-Key, value: "file://shop#key"}` sends the secret as the whole value of a header of the vendor's own.
- `{module: basic, username: "file://shop#name", password: "file://shop#password"}` sends `Authorization: Basic`. The name is masked in the answer like the password, because with some vendors it is the key. So an ordinary word as the name, or a password of one letter, becomes asterisks wherever an answer has it, also inside other words, and the log says that a credential was echoed.

An upstream can have several, such as a key in a header beside `basic`. Two modules that set the same header are an error. A header that a module sets is never taken from the caller. A secret with a line end or another control character inside is not sent and the call ends as `not-sent`, `credential-unavailable`.

A token and a key are one word. With a space inside, such as `Token abc`, they are not sent either: a vendor that repeats the key without the word before it would show it to the caller. A space or a tab at the end of the stored value counts too, so store the secret without it. The state of all integrations shows such a secret as `ok`, as it can be read; the call's reason is `credential-unavailable`.

One vendor may give out several keys for one host, such as one for each sender's domain. A grant can name its own `auth`, which stands in place of the upstream's. The rules of the grant then decide which key a call gets:

```yaml
grants:
  mail-first: {principal: web, upstream: mail, method: POST, path: /emails, fields: {from: {in: [info@first.example.com]}, …}}
  mail-second: {principal: web, upstream: mail, method: POST, path: /emails, auth: [{module: bearer, token: "file://mail#second"}], fields: {from: {in: [info@second.example.com]}, …}}
```

Make the rules of two such grants exclude each other: when both allow a call, the first by name does. The state of all integrations and `refresh` count the keys of the grants among those of the upstream, so `missing` can mean one of them. A suspension of one of these grants stops the other one too when they share the principal, the method and the path; see [Limits](#limits).

Two such grants with a daily limit share its total and its memory of operations, as the total belongs to the operation of the vendor and not to a key. When the keys are of two accounts, put the field that tells them apart into `by`. Otherwise an operation that went out under one key ends under the other as `already-sent`.

## Client certificate

`{module: client_certificate, certificate: "file://bank#certificate", key: "file://bank#key"}` proves Posel to the vendor in the TLS handshake. Both are in PEM, the certificate first and its chain after it. It goes beside other modules, such as a key in a header, and an upstream can have one.

- Without a usable pair the call ends as `not-sent`, `credential-unavailable`. A changed pair is used by the next new connection; an open one keeps the pair it began with.
- `renegotiation: true` is for a vendor that asks for the certificate only after it has read the request. Posel then allows one new handshake in a connection of TLS 1.2. Leave it out unless the vendor needs it: the call then fails with the reason `connection`.
- With TLS 1.3, and with renegotiation, the vendor can refuse the certificate when it already has the request. Such a call is `maybe-sent`. With TLS 1.3 its reason can also be `connection`, when the connection breaks before Posel reads the vendor's alert.
- A vendor with which Posel shares no cipher ends the handshake by the same alert as one that refuses the certificate, so the reason is `client-certificate` then too.

`{module: call_number, name: X-Request-Id}` sends the number of the call, the one in `X-Posel-Call`, in a header of the vendor's own. It is no secret; it lets the vendor find the call in its log.

## Bodies

The upstream names the format of its bodies, `body: {module: json}`, and a grant can name its own in its place. A body in another format is refused, and so is one that two readers could take in two ways.

- `json`. Rules name the values by their path, such as `totalPrice.amount` or `to[]`. A rule judges every item of an array on its own; `maxItems` says how many there may be, see below.
- `form` is `application/x-www-form-urlencoded`. Values have no type. A name that comes twice needs `repeat: true` in its rule.
- `multipart` is `multipart/form-data`, for files. A part without a file name is a value under its name. Of a file called `file` the rules see `file.filename`, `file.type` and `file.size` in bytes. Name all three, as a field without a rule is refused.
- `gpwebpay`, [below](#gp-webpay).

`maxItems: 1` in the rule for `to[]` or `lines[].sku` lets through an array of one item. It limits the array that the last `[]` of the name stands for:

- It counts the items, not the values of that one field: a second item without a `sku` is over the limit too.
- An array inside an array has the limit for each one, so with `lines[].tags[]` it is the tags of every line.
- One rule of the array is enough. When more have a limit, the lowest holds.
- It does not allow an empty array. For that add a rule for `to` with `emptyArray: true` and `optional: true`, and make the rules of the items optional.
- A name that differs only in case counts as the same one, as some vendors read it so.
- It is for JSON alone. In a query and a form a name that comes twice may be one item or two, depending on the server, so there `maxItems` is an error.

Without `maxItems` a caller can put several operations into one call to a vendor that takes them in bulk. Each of them passes the rules, but they are one call for `calls` and in the log.

The vendor gets the form or the file byte for byte as the application wrote it. Posel does not look into a file: `file.type` is what the application says about it. Set `maxBody`, or a file over 64 KiB is refused.

Of `multipart` Posel takes one spelling, that of the common clients:

- The boundary has letters, digits, `.`, `_` and `-` only. It stands nowhere but between the parts, there is no text before the first part or after the last one, and lines end with CR LF.
- A part has `Content-Disposition: form-data` with the name and the file name in quotes. A file has a `Content-Type` too, and a value has none, as some servers take a value with a type for a file. Any other header, `filename*` included, is refused.
- The name of a part has no dot. A file has a name that is not empty: Bun sends an unnamed `Blob` with an empty one, which is refused. The name has no slash, backslash, semicolon or quote, neither as `%22` nor as `&#34;`.
- At most 1,000 parts. A value is text in UTF-8.

`explain` takes a body as text, so it cannot judge a file and refuses a body that is not UTF-8.

A name that is both in the query and in the body is refused as `query-refused`, whatever is under it: some servers merge the two and let one win.

## Login with a name and a password

`auth: [{module: json_login, url: …, username: …, password: …}]` posts both as a JSON object to `url`, reads a token from the JSON answer and sends it as a bearer. `usernameField`, `passwordField`, `tokenField` and `expiresField` rename the members, `lifetime` is used when the answer states none. The login takes at most 10 seconds and counts into `answerTimeout`. When it leaves less than half of that to a call other than `GET` and `HEAD`, the call is not sent and ends as `not-sent`, `timeout`; the next one has the token ready.

One token serves all calls until a minute before it ends, also after a new revision. It is kept in memory only. A changed password gets a new token.

When the vendor answers 401, the caller gets that answer and Posel forgets the token, so the next call logs in again. The refused call is not repeated. If it had a daily limit, its amount stays and the same operation ends as `already-sent`, unless `refusals` has 401. List it when this vendor checks the token before it does anything.

A login that fails means `not-sent`, with the reason `login-refused`, `login-unreachable` or `login-answer`. After `login-refused` Posel does not try the same password again for 15 seconds, so that traffic does not lock the account. A changed password is tried at once.

A suspension ends a login too. It is confirmed when the login has ended, unless calls of another upstream wait for the same one.

See `examples/json-login.yaml`.

## Login of a service account

`auth: [{module: jwt_bearer, url: …, issuer: …, key: …, scope: …}]` is for a vendor that gives an application a name and an RSA key, as Google does. Posel signs a statement with the key (RS256, RFC 7523) that names the `issuer`, the `scope` and the `url` as its audience and holds for an hour. It trades the statement at `url` for a token and sends that as a bearer. The answer must have `access_token` and `expires_in`.

`issuer` and `key` are references. When the vendor hands out one JSON file, store it as it is and name its fields: `file://warehouse#client_email` and `file://warehouse#private_key`. The key is a PEM block without a password, PKCS #8 or PKCS #1. One that cannot be read or sign ends the call as `not-sent`, `signing-key-invalid`. The name is no credential, so an answer may have it.

The host of `url` must be among those that the bootstrap allows. For the token, a refused login, a changed key and a suspension the same holds as for the login with a password.

See `examples/service-account.yaml`.

## Files in answers

`binaryAnswers: {types: [audio/mpeg], maxBytes: 67108864}` of an upstream lets the application download files of these types. Without it no body passes that is not text.

- `types` are exact and come from a fixed list: `audio/mpeg`, `audio/wav`, `image/jpeg` and `image/png`. Text, `application/octet-stream` and documents such as PDF, whose text is compressed, are not on it. A type cannot be in `answerTypes` as well. Posel believes the type the vendor states and does not look whether the bytes are of it.
- Only an answer with the status 200 is a file. An error of the vendor passes as text or not at all.
- `maxBytes` has no default. A file that announces more ends the call as `maybe-sent`, `answer-too-large`. One that does not announce its length and goes on after the limit breaks off, so the application's client reports an error and never a shorter file. The log has the same reason.
- A file must say where it ends, by its length or in chunks. One that ends with the connection looks the same when it was cut, so the call ends as `maybe-sent`, `answer-without-end`.
- A file that does not pass changes nothing for a daily limit: the vendor answered 200, so the call counts as done.
- Posel streams a file, whatever its size. To look through it takes about 200 KiB of memory with a credential of a usual length, and up to 2 MiB in a file full of escapes. With a credential of 2,000 characters both are about five times as much.
- Posel looks for the credentials in the bytes in the spellings it knows from text. It never writes asterisks into a file, because nobody would know that the file is damaged. A credential in the first part withholds the body, a later one breaks the answer off, without the last bytes before it. The log says that the vendor echoed a credential.
- In a file an HTML entity counts for the character it means, and the part that waits for more always has the same length. So where a file is cut or ends says nothing about a credential. The time to look through one differs by about ten nanoseconds for each place where the file agrees with a credential by one more character.
- A credential of a few characters, such as a short name in `basic`, can be in a file by chance. Such a file never passes.
- Set `calls.atOnce` as well: to look through a file costs time of the processor.
- What Posel cannot see in a file is in [Limits](#limits). Name only what the application reads, and only for a vendor that has no reason to put a credential into its files.
- Requests stay text, apart from the files of a multipart body.
- It cannot stand beside a module of `auth` that verifies the answers.

An older Posel refuses a spec with `binaryAnswers`. Before you go back to one, apply a spec without it.

## Running it

`Dockerfile` builds an image with the binary, CA certificates and nothing else: no shell, no root. It needs no writable disk when the state is a table. Give it the bootstrap at `/etc/posel/posel.yaml` or another `--config`. A published version is never replaced: a new image has a new tag.

`health: 127.0.0.1:8081` in the bootstrap opens a port that answers `GET /health` over plain HTTP: 200 when a revision runs, 503 when none does or the process is ending. `posel health --config …` asks it from inside the container and ends with 0 or 1. Health does not depend on the state's table, a secret or a vendor: to restart Posel would mend none of them.

With `management.spec` the first start is ready by itself. Without it an instance is not ready until somebody applies a spec, so give it that time before the platform replaces it.

There is no address for metrics. Each call is one line of JSON in the log with its upstream, grant, result, reason and times, and a platform can count those.

`grant` names the grant that allowed the call and is empty when none did. When the grants of the call's operation refused a field of its body, `refusedBy` lists them. A call that its grant allowed and the daily limit stopped names that grant. A suspension may stop a call before its grant is known.

## The end of the process

On SIGTERM Posel takes no new connections and lets running calls finish for `gracePeriod` (20 seconds by default). A call that is still running then, or still being received, ends as `maybe-sent` or `not-sent` with the reason `stopping`.

Then it has up to 9 seconds more: 2 for the last answers, 2 for management and 5 to write down how calls with a daily limit ended. So the platform must wait at least `gracePeriod` plus 10 seconds before it kills the process. Give it more on a slow disk: a write to the file that has begun cannot be interrupted. An end that was not written in time is in the log as `the end of a call is lost`, with its reservation and attempt. Its amount stays; look at the vendor before you release it.

## Limits

- An identity token can be replayed until it expires. `maxLifetime` of the trust bounds that; the default is 10 minutes.
- Masking covers a credential as it is and with any of its characters escaped for JSON, a URL or HTML. A vendor that wants to give the credential away in another form can. Therefore only a body in JSON reaches the application. An upstream whose vendor answers in another format names it: `answerTypes: [application/xml]`. Name only what the application reads. A body without a type never passes. An HTML entity counts for the character it means, so one that HTML does not know hides nothing.
- A passed body is text in UTF-8 without a zero byte, whatever its header says: in another encoding the mask would find nothing. A body that breaks this at its start is withheld. One that breaks it later ends there, as an answer that breaks off. So the status of an answer goes out with the first part of its body. Binary bodies pass only as [files](#files-in-answers).
- What comes back never says how much of a credential a caller has guessed, only whether it has all of it. So the end of a text waits until its line ends, up to about 50 times the length of the longest credential and at least 4 KiB, and an answer that breaks off comes without the part that still waited. Whole lines, such as the events of a stream, pass at once. A vendor that streams without line ends reaches the application with a delay. A credential must be long and random: Posel cannot stop an application from trying whole ones, many in one call.
- In a file the mask knows the same spellings of a credential as in text and no others. A file may also hold a credential compressed, in UTF-16 or as a picture of it. In text such bytes do not pass, unless the vendor writes them in base64; in a file they do, and nobody learns of it.
- Of the vendor's headers the application gets `Content-Type`, `Content-Length`, `Content-Language`, `Date`, `ETag`, `Last-Modified` and `Retry-After`.
- Compressed answers are refused, because a credential in one could not be masked.
- A JSON body has at most 10,000 values and names of at most 256 bytes, a form or a multipart body at most 1,000 fields or parts. A body may have 64 KiB unless the upstream sets `maxBody`. The whole body is read before the call is sent.
- `min` and `max` compare numbers, so they let a fraction through. Where only whole units make sense, add `pattern: '\d+'`.
- `Range` is not passed on. A credential the vendor echoes could be read in two halves, and neither would be masked.
- An upstream is recognized by its origin. One apply that changes both its name and its origin leaves a suspension behind.
- A suspended grant does not cover a new grant that allows the same call by another path, nor another principal's. It does cover another grant of the same principal for the same method, path and operation, such as one for another merchant or with another key. There is no stop for one operation of all principals. Suspend the upstream or the principal instead.
- Applications are served over HTTP/1.1 and TLS 1.3 only. HTTP/1.0 is refused.
