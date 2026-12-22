# Posel without Caddy

A probe, not a product: the part of Caddy's API that Posel uses, on plain `net/http`. The build swaps Caddy for this
module (`go build -modfile=probe/without-caddy/posel.mod`) and compiles Posel's own code unchanged, so the same tests
show what Caddy does for Posel and what it would cost to do without it.

Left out: reload, HTTP/2 tuning, sockets handed over between processes, ACME, metrics, Caddyfile, admin API.
