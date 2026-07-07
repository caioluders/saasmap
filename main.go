// Command saasmap enumerates third-party SaaS/tenants used by an organization,
// starting from a single domain. It only queries public, intentional discovery
// endpoints — it never attempts authentication bypass or exploitation.
package main

import (
	"os"

	"github.com/caioluders/saasmap/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
