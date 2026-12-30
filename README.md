# Namely Core

Namely Core is an experimental portable DNS runtime. A direct resolver, embedded UDP/TCP listeners and a foreground CLI share its ordered resolution policy without changing system DNS. It is not a production resolver: DNS support is limited to A and AAAA, and complete response validation is not implemented. Its Go API and CLI are experimental and may change without compatibility guarantees.

CI runs the following commands on Linux and cross-builds for Darwin. Run them on macOS as well to exercise the native networking tests:

```sh
go build ./...
go test -race ./...
```

The tests use loopback fixtures. The lookup adapter binds its outbound IPv4 socket to the named interface using `IP_BOUND_IF` on macOS and `SO_BINDTODEVICE` on Linux, and rejects an unknown interface. On macOS it reads the option back before sending. The loopback lookup and a separate socket probe verify macOS loopback operation; Linux interface binding is not yet verified on a Linux host. Other platforms reject interface binding. Cancellation closes the upstream connection so a blocked read returns promptly; servers close with a bounded shutdown. The internal adapter checks response identity and question and retries truncated UDP replies over TCP to the same IPv4 resolver and interface. Its DoH transport uses HTTPS and an explicit literal bootstrap address without consulting system DNS or an HTTP proxy. Complete DNS response safety remains future work.

The adapter pins `codeberg.org/miekg/dns` v0.6.158 (BSD 3-Clause). Its compiled dependencies are `golang.org/x/crypto` v0.59.0, `golang.org/x/net` v0.63.0 and `golang.org/x/sys` v0.50.0, each under a BSD 3-Clause license. Their upstream license and notice files apply to redistribution. The module requires the Go version recorded in `go.mod`. No release or stable API is declared.

## Configuration

`ParseProfile` validates a version 1 YAML profile without network access. `ConfigStore.Reload` replaces its current profile only after complete validation; `Current` returns an independent copy. The policy resolver and CLI use this configuration API. Networks and routes retain their declared order, and `via: {}` explicitly selects no private networks.

```yaml
---

version: 1
resolver: https://1.1.1.1/dns-query
networks:
  - name: example
    resolver: 192.0.2.1
    identity:
      gateway_mac: "02:00:00:00:00:01"
    cidrs: [192.0.2.0/24]
routes:
  - domain: "*.example.test"
    via:
      example: "*.internal.example.test"
```

Profiles reject unknown fields, including obsolete `zones` and `sources`, duplicate mapping keys, undeclared networks, invalid addresses and unbound wildcard rewrites. Each network requires exactly one gateway MAC or DNS-record identity and at least one CIDR. The YAML parser `gopkg.in/yaml.v3` v3.0.1 is licensed under MIT and Apache 2.0; its upstream license files apply to redistribution.

## Network checks

The experimental `VerifyNetworkIdentity`, `AddressInNetwork`, and `VerifyEgress` helpers support policy resolution. DNS-record identity queries the configured literal resolver directly on the specified interface. Gateway identity is supported on macOS through the interface-scoped default route and neighbor cache. An absent neighbor entry fails closed; the check does not send an endpoint probe to populate it. Other platforms currently reject gateway identity. Route verification asks the operating system which interface it selects for the address; it does not probe the destination. These checks do not authenticate a network against spoofing.

## Ordered resolution

`Resolve` combines a validated profile with live interface discovery. It tests each selected network's identity before sending the rewritten service name, in profile network order. DNS-record identity uses only the interface selected by the system route to that resolver; gateway identity checks available interfaces because a VPN can change the default route. NXDOMAIN advances to the next eligible network; NODATA stops. Confirmed upstream errors and address or egress failures return SERVFAIL. The result names the original canonical query and contains A or AAAA addresses. No application endpoint is probed. No system DNS settings are changed.

For a hostname-based public DoH resolver, provide its literal IP and port in `ResolveOptions.PublicBootstrap`; TLS still validates the configured hostname. Literal public DNS resolvers use the operating system route to select an interface. Embedders may supply transient interface candidates and resolver endpoints through options; endpoint IPs must match the profile. The profile format does not require an interface inventory. The current direct resolver accepts A and AAAA and follows up to eight CNAME aliases through the selected upstream, validating all returned addresses before exposing them under the original name. It rejects loops, unrelated or mixed records, wildcard owner or target names, and prohibited addresses. It does not expose CNAME records or provide complete response validation. Validated CNAME chains in NXDOMAIN responses advance to the next eligible source unless a source has already been selected. Negative TTL metadata is available only when an applicable SOA is present; it is bounded by the SOA TTL, SOA minimum and any alias TTL. Positive TTL metadata is the minimum answer and alias TTL. Zero TTL is represented explicitly and should not be cached. Private network resolvers must be literal IP addresses. The legacy `Listen` proof remains separate; use `ListenResolver` for policy-backed DNS.

`NewResolver` creates an independent resolver for related A and AAAA lookups. It retains at most 1,024 source selections and 1,024 cached answers. A selection lasts at most one second; answers expire at the earliest of their upstream TTL and the remaining selection lease. Earlier private NXDOMAIN responses also bound a later source selection; without a usable negative TTL, the later result is not retained. NXDOMAIN and NODATA are cached only with usable negative TTLs, and transient failures are never cached. Concurrent identical requests share work; different names can resolve concurrently. An optional `ResolveOptions.Clock` permits controlled expiry. The host must call `Invalidate` on interface, VPN, sleep and wake transitions; Core does not subscribe to operating-system events. `Reload` validates a complete YAML profile before atomically replacing it and invalidating prior state. In-flight work from an older generation is canceled and its callers retry against the new state. Automatic host event wiring is not implemented. If transient `ResolveOptions` such as explicit interface candidates or endpoints change, construct a new resolver with the new options. The package-level `Resolve` performs independent lookups without caching. Do not mutate a resolver's profile or options while it is in use.

The direct `Resolution` reports `AuthenticatedData` as false: Namely does not validate DNSSEC or assert authentication for rewritten answers. HTTPS and SVCB questions are rejected by this experimental direct API, so their address hints are never forwarded. The legacy proof listener remains separate from `Resolve` and is not covered by this policy. Negative responses without a usable SOA have no negative TTL and must not be cached as negative answers.

## Portable commands and embedding

Build `go build -o namely ./cmd/namely` and run `namely version`, `namely validate -config profile.yml`, `namely lookup -config profile.yml example.test`, or `namely serve -config profile.yml -listen 127.0.0.1:5353`. Lookup uses the direct API and needs no listener privileges. Serve opens UDP and TCP listeners and runs until interrupted. Neither command changes system DNS. For a hostname-based DoH resolver the direct Go API must provide a bootstrap address; the CLI currently has no bootstrap option.

An embedding executable can call `cli.Run` with its own version string, or `cli.RunWithOptions` to provide transient resolver options. Version output reports the executable and Core module versions when Go build metadata is available. `NewResolver` provides independent state; `ListenResolver` accepts a resolver so UDP and TCP can share it. Close the returned servers when done. The older `Lookup` and `Listen` functions are retained as experimental proof interfaces.

Version 1 YAML is validated strictly; unsupported versions and unknown fields fail validation. CLI syntax, output, and Go APIs are experimental and do not yet promise backwards compatibility. The server synthesizes answers under the requested name, clears authenticated-data assertions, and emits negative TTL metadata when available. It does not validate DNSSEC.

## Local DNS analytics

Collection is off by default. Serve allows one second for analytics startup. If
startup times out, DNS starts without recording and emits a diagnostic. Retry
collection by restarting serve after checking the analytics directory. At shutdown,
serve waits up to one second for the final analytics flush and reports if it is
incomplete. To enable it on Darwin or Linux, start
`namely serve --config profile.yml --stats-dir DIR`. Use a dedicated local
directory with a real, existing parent path. On macOS, use `/private/var` for
paths under `/var`. Namely creates the final directory with mode 0700, requires
owner-only store files with mode 0600, and allows one writer per store. The
database and summaries contain DNS names. Choose a directory accessible only
to the account running the listener.

`namely stats status --stats-dir DIR` shows writer health, retention, committed
client and exchange totals, coverage bounds and known losses. Add `--json` for
machine-readable output. Bounds can span gaps. A stale heartbeat or unclean
exit can leave the final interval unmeasured. SQL write failures and queue
overflow can lose analytics records while DNS continues to respond.

Inspect activity from another terminal using the same directory:

```sh
namely stats --stats-dir DIR --since 7d
namely stats top --stats-dir DIR --group-by domain --limit 20
namely stats domain example.test --stats-dir DIR --since 24h
namely stats history --stats-dir DIR --network public --cache miss --limit 50 --json
namely stats watch --stats-dir DIR --domain example.test --failures --json
```

Historical reports default to 24 hours. `--since` accepts positive Go durations
or whole days such as `7d`; `--limit` bounds history and rankings. Filters
combine: `--domain` matches an exact normalized hostname, `--route` an exact
route, `--network` is `public`, `none`, or `private:NAME`, and `--cache` is
`hit`, `miss`, or `joined`. `--failures` selects failed requests. Watch emits
new events after subscription, and JSON watch emits one object per line.
Reports identify coverage, gaps and bucket precision; median and p95 are
estimates from merged latency histograms, not exact per-request percentiles.

Names remain in both events and summaries for their respective retention
periods. Client addresses, answer addresses, packets and raw errors are not
retained. Restrict backups as carefully as the store. Clear is logical deletion,
not forensic erasure. If status shows a degraded writer or known drops, inspect
the private directory and available capacity; clear or shorten retention only
when the history can be discarded, or increase the configured budget on the
next start. Recording retries subsequent batches, but lost records cannot be
reconstructed. A stale heartbeat or unclean shutdown can leave an unknown gap.

The default retention is 24 hours for events, 30 days for hourly summaries and
365 days for daily summaries. Override them on `serve` with
`--stats-retain-events`, `--stats-retain-hourly` and `--stats-retain-daily`.
Durations must be positive and increasing. They accept Go durations and day
counts such as `7d`. `--stats-disk-bytes` changes the default 256 MiB SQLite
budget, including space reserved for rollback. The writer uses a shared
2,048-record nonblocking queue for client receipts and upstream attempts, with
batches of up to 256 records. The SQLite budget covers the database and
rollback journal; small control files are outside that budget. When space runs
out, collection reports loss and retries subsequent batches. SQLite may reuse
space freed by retention or clear. An inactive store still enforces expiry when read, and a
writer prunes it at startup and periodically.

`namely stats clear --stats-dir DIR` removes the current events, summaries and
counters and keeps the configured retention. A successful clear coordinates
with any active writer before returning. Clear provides logical deletion.
Starting `serve` without `--stats-dir` stops collection and keeps the existing
store available for local inspection.

The CLI uses `modernc.org/sqlite` v1.64.0, a pure-Go driver with BSD 3-Clause
and upstream SQLite notices. The compiled Public Suffix List data comes from
[publicsuffix/list at d6c92f1](https://github.com/publicsuffix/list/blob/d6c92f1bbb7433e5db7b8405c25d4035fb8ff376/public_suffix_list.dat)
under [MPL 2.0](https://github.com/publicsuffix/list/blob/d6c92f1bbb7433e5db7b8405c25d4035fb8ff376/LICENSE). The
[x/net generator](https://github.com/golang/net/blob/v0.63.0/publicsuffix/gen.go)
builds the lookup tables from that dataset.

## Synthetic performance fixture

Run `go test -run '^TestSyntheticPerformance$' -count=1 -v` to measure a loopback UDP fixture with a fixed clock and one A record. The cold sample invalidates resolver state before each of 100 queries; the warm sample repeats the cached query 1,000 times. Allocation probes use `testing.AllocsPerRun` (including invalidation in the cold probe). Results depend on hardware, operating system and load, and are not a production latency or resource guarantee.

A baseline on Darwin arm64, Apple M4 Pro, Go 1.27.5 measured cold p50 191.25 µs and p95 340.833 µs, warm p50 84 ns and p95 125 ns, and 606 cold and 2 warm allocations per operation. The cold sample sent 100 upstream requests and the warm sample sent none. The cold allocation probe sent 101 requests, including its warm-up iteration. This fixture does not measure idle CPU or memory footprint. After diagnostics were added, the same fixture measured cold p50 189.125 µs and p95 290.166 µs, warm p50 83 ns and p95 125 ns, with 608 cold and 2 warm allocations per operation; upstream counts remained 100 cold and zero warm.

Run the analytics qualification fixture with:

```sh
NAMELY_QUALIFY=1 go test ./internal/stats -run '^TestAnalyticsQualification$' -count=1 -v -timeout 15m
```

It sends a synthetic loopback trace simultaneously to listeners with collection
off and on, while reading reports and watch. It runs for approximately eleven
minutes. `NAMELY_QUALIFY_SMOKE=1` shortens the trace for a smoke check. It is a
local measurement, not a throughput guarantee; allocation and memory figures
include the fixture, clients and background work.

On Darwin 15.6.1 arm64, Apple M4 Pro and Go 1.27.5, a run sent 6,000
queries per side at 10.00/s, then 15,000 per side at 499.94/s. Wire latency
p50/p95 was 1.170/13.279 ms off and 1.217/13.360 ms on during the normal
phase; the burst measured 0.380/10.995 ms off and 0.394/10.993 ms on. All
replies matched the fixture, and all 21,000 client records were committed
without reported loss, including 103 joined requests. Watch emitted 21,000
lines and 626 concurrent reports succeeded. The store occupied 4,530,479 bytes;
the combined process allocated 7.10 GB over the run, used 15.88 MB of heap at
the final sample and reached a sampled 63,360 KiB RSS. A separate warm UDP
probe measured 376 allocations per request off and 377 on, including other
process activity. Listener and writer shutdown took 22 ms.

A separate synthetic 1 MiB budget run returned successful A answers for all
1,400 requests while recording 128 and reporting 1,272 dropped client records;
clearing the store restored collection. These figures describe this workload,
hardware and configuration, not a capacity guarantee. High-cardinality names,
concurrent readers, storage speed and other traffic can change the limits.

## Opt-in diagnostics

`Resolver.ResolveWithDiagnostics` returns the normal resolution, an explanation and an error. The explanation reports the first matching route pattern (empty if none), selected network (`public` for the public resolver, distinguished from a network of that name by `SelectedPublic`), cache state (`miss`, `hit` or `joined`), remaining source lease and ordered decision events. A cache hit reports the cached result kind rather than replaying the original lookup's events. A joined request receives an independent copy of the shared lookup's events. A zero lease means no reusable selection remains. On cancellation or invalidation an explanation may be incomplete.

Each event also has a `Public` flag to distinguish the public resolver. Event causes include `not_mapped`, `lease_skipped`, `lease_selected`, `interface_unavailable`, `identity_failure`, `identity_timeout`, `nxdomain`, `nodata`, `answer`, `timeout`, `upstream_error`, `upstream_failure`, `range_violation`, `route_error`, `invalid_response`, `no_matching_rule`, `empty_mapping` and `fallback`. Identity checks establish eligibility, not cryptographic authentication. The explanation contains configured rule and network names but no query name, endpoint, identity value or raw error; treat configuration labels as potentially sensitive. Diagnostics are returned only to the caller and no query history is retained. In-flight decision data is discarded after the shared request finishes and is not retained with cache entries.

## Release candidates

Release archives contain the CLI for Darwin and Linux on amd64 and arm64,
this project's license, dependency licenses and notices, and build information.
They are unsigned and are not notarized. SHA256SUMS detects accidental changes;
it does not authenticate the publisher. Release candidates are experimental;
stable release requires separate macOS and VPN qualification.

To rehearse locally from a clean checkout, run `scripts/release_test.sh` and
`scripts/release.sh build v0.1.0-rc.1 /tmp/namely-core-rc`. The version command
reports the version and source revision; BUILD-INFO records both as well.
Verify the checksums with `cd /tmp/namely-core-rc && shasum -a 256 -c SHA256SUMS`.
Use a fresh output directory for each rehearsal.

Publication requires separate approval. Once approved, verify the candidate
commit and that the semantic version tag is unused, then create and push that
exact tag. The release workflow checks the tag before building and publishing;
a branch dispatch cannot publish. A release candidate is marked prerelease.
No signing or notarization is performed. If a release is faulty, stop adoption,
restore the previously approved binary or remove the CLI, and separately
authorize any public release withdrawal or replacement. Never move an existing
tag; issue a new version after correcting and reviewing the candidate.
