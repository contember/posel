# Backlog

Work that was considered and left out for now. Each item says why and what would bring it back.

## Webhook ingress

Posel could also receive webhooks: terminate TLS, verify the vendor's signature and forward the request to the application, so the application never holds the webhook secret.

Left out because:

- Most webhook secrets only let their holder forge an event. They cannot call the vendor, so moving them protects little.
- Durable delivery needs a queue and storage, which Posel does not have.
- Some webhooks need the application's answer at once, for example telephony markup or a challenge that must be echoed.
- It would put anonymous internet traffic into the process that holds the vendor credentials.

Worth another look when:

- a vendor uses one secret both to sign webhooks and to authorize outbound calls, and that secret should leave the application, or
- webhooks are lost while the application is down.

If it is built, it runs as a separate process with its own role and only the webhook secrets. It limits the size, verifies the signature over the raw body, answers challenges and forwards to one fixed URL with Posel's own identity.
