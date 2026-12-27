# Namely Core

Namely Core is an experimental portable DNS runtime. This initial proof runs a synthetic A lookup directly or through a UDP or TCP listener without changing system DNS. It is not a production resolver: routing, identity, complete DNS semantics, response validation, caching and configuration are not implemented. Its Go API is experimental and may change without compatibility guarantees.

Run the same commands as CI:

```sh
go build ./...
go test -race ./...
```

The tests use loopback fixtures. The lookup adapter binds its outbound IPv4 socket to the named interface using `IP_BOUND_IF` on macOS and `SO_BINDTODEVICE` on Linux, and rejects an unknown interface. On macOS it reads the option back before sending. The loopback lookup and a separate socket probe verify macOS loopback operation; Linux interface binding is not yet verified on a Linux host. Other platforms reject interface binding. Cancellation closes the upstream connection so a blocked read returns promptly; servers close with a bounded shutdown.

The adapter pins `codeberg.org/miekg/dns` v0.6.158 (BSD 3-Clause). Its compiled dependencies are `golang.org/x/crypto` v0.59.0, `golang.org/x/net` v0.63.0 and `golang.org/x/sys` v0.50.0, each under a BSD 3-Clause license. Their upstream license and notice files apply to redistribution. The module requires the Go version recorded in `go.mod`. No release or stable API is declared.
