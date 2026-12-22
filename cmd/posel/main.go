// Command posel is Caddy with Posel's modules and nothing else of its own.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/contember/posel/manage"
	_ "github.com/contember/posel/modules/gpwebpay"
	_ "github.com/contember/posel/modules/identity"
	_ "github.com/contember/posel/modules/mailbox"
	_ "github.com/contember/posel/modules/metagraph"
	_ "github.com/contember/posel/modules/provider"
	_ "github.com/contember/posel/modules/static"
	_ "github.com/contember/posel/modules/token"
	_ "github.com/contember/posel/modules/twilio"
)

func main() { caddycmd.Main() }
