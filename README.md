# Posel

An HTTP gateway for calls to external APIs. An application calls Posel instead of the vendor, so it never holds the vendor's keys, passwords or client certificates. Posel checks that the caller may perform the operation, adds the credentials and forwards the request.

**Status:** spike. The code in this repository answers whether Posel can be built as Caddy modules. It is not ready for production and nothing in it is stable.

## Try it

```bash
make spike
```

This builds the binary, starts a local mock of every vendor and runs all scenarios. It calls no real service.

- `examples/`: one configuration for each kind of integration. The tests run these files.
- `core/`: rules, secrets, tokens and the last step of a call, the transport.
- `modules/`: ways to authenticate to a vendor, body formats, identity of callers, secret stores.
- `manage/`: the bootstrap file, the management API with its store, replicas and the `posel ctl` client.
- `probe/without-caddy/`: the same code on plain `net/http`, to see what Caddy does for it.

[docs/spike.md](docs/spike.md) describes how it works and what it cannot do.

## License

MIT
