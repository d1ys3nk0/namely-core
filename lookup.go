// Package namely provides an experimental direct DNS lookup proof.
package namely

import (
	"context"
	"net/netip"

	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

// Lookup queries an IPv4 address using a source address assigned to the intended interface.
func Lookup(ctx context.Context, server, name, source string) (netip.Addr, error) {
	return adapter.Lookup(ctx, server, name, source)
}

// Server is an experimental DNS listener.
type Server = adapter.Server

// Listen starts a proof-of-concept listener without changing system DNS.
func Listen(network, address, upstream, source string) (*Server, error) {
	return adapter.Listen(network, address, upstream, source)
}
