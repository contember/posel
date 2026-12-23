# Posel

An HTTP gateway for calls to external APIs. An application calls Posel instead of the vendor, so it never holds the vendor's keys, passwords or client certificates. Posel checks that the caller may perform the operation, adds the credentials and forwards the request.

**Status:** early. It runs and is tested against local mocks; it has not carried production traffic. It can add a key in a header, a name with a password or a bearer key, log in for a short-lived token and sign requests of the GP webpay WS API.

- [How it works](docs/how-it-works.md): the way of a call, what the application learns, management and limits.
- [Backlog](docs/backlog.md): what was left out and why.

## Try it

Posel needs the Go version named in `go.mod`; the `go` command fetches it.

```bash
go build -o bin/ ./cmd/posel
bin/posel check --config examples/posel.yaml
bin/posel run --config examples/posel.yaml
```

`examples/posel.yaml` is the operator's file: ports, certificates, where secrets come from and which hosts may be called at all. `examples/mail.yaml` is a spec: who may call what. `docker build .` makes an image; see [Running it](docs/how-it-works.md#running-it). The commands `plan`, `apply`, `rollback`, `pause`, `resume`, `explain` and others talk to a running instance over mutual TLS; `posel --help` lists them.

## Development

```bash
go vet ./...
go test ./... -race
```

The end-to-end tests build the binary and run it against mocks on localhost. They call no external service. The tests of the shared state need a local DynamoDB and are skipped without one:

```bash
docker run -d -p 127.0.0.1:8000:8000 amazon/dynamodb-local
POSEL_TEST_DYNAMODB=http://127.0.0.1:8000 go test ./...
```

Dependabot looks once a week for newer Go modules, base images in `Dockerfile` and actions, and opens one pull request for each of the three that has any. It does not raise the Go version in `go.mod` by itself: CI fails on its pull request with a new Go version in the image until a person writes the same one there. `govulncheck` and DynamoDB Local in `.github/workflows/ci.yml` are updated by hand. CI looks for known vulnerabilities on every pull request and once a week.

## License

MIT
