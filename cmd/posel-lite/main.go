// Command posel-lite is a build without the vendor modules. The tests use it as the replica that lacks one.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/contember/posel/manage"
	_ "github.com/contember/posel/modules/identity"
	_ "github.com/contember/posel/modules/provider"
	_ "github.com/contember/posel/modules/static"
	_ "github.com/contember/posel/modules/token"
)

func main() { caddycmd.Main() }
