# Namely Core

Namely Core is an experimental portable DNS runtime. This initial proof runs a synthetic A lookup directly or through a UDP or TCP listener without changing system DNS. It is not a production resolver: routing, identity, complete DNS semantics, response validation, caching and configuration are not implemented. Its Go API is experimental and may change without compatibility guarantees.

Run the same commands as CI:

```sh
go build ./...
go test -race ./...
```

The tests use loopback fixtures. On macOS they also set and read back `IP_BOUND_IF` for the loopback interface and verify a packet arrives; this separately demonstrates platform capability. The lookup proof currently binds a source address, not an interface, and therefore does not establish production interface selection. Linux skips that macOS-specific demonstration. Cancellation closes the upstream connection so a blocked read returns promptly; servers close with a bounded shutdown.

The adapter pins `codeberg.org/miekg/dns` v0.6.158 (BSD 3-Clause). Its compiled dependencies are `golang.org/x/crypto` v0.59.0, `golang.org/x/net` v0.63.0 and `golang.org/x/sys` v0.50.0, each under a BSD 3-Clause license. Their upstream license and notice files apply to redistribution. The module requires the Go version recorded in `go.mod`. No release or stable API is declared.
