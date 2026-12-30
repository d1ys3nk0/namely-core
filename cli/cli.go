// Package cli provides portable Namely commands for embedding in another executable.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

// Run executes a portable command. version identifies the embedding executable.
func Run(ctx context.Context, args []string, out, errout io.Writer, version string) int {
	return RunWithOptions(ctx, args, out, errout, version, namely.ResolveOptions{})
}

type processContextKey struct{}

// RunProcess executes a CLI owned by the current process. On watch interruption
// the process may exit even if its output is blocked.
func RunProcess(ctx context.Context, args []string, out, errout io.Writer, version string) int {
	return Run(context.WithValue(ctx, processContextKey{}, true), args, out, errout, version)
}

// RunWithOptions executes commands with transient resolver options.
func RunWithOptions(ctx context.Context, args []string, out, errout io.Writer, version string, opts namely.ResolveOptions) int {
	return runWithOptions(ctx, args, out, errout, version, opts, func(ctx context.Context, path string, opts stats.Options) (analyticsWriter, error) {
		writer, err := stats.Start(ctx, path, opts)
		if err != nil {
			return nil, err
		}
		return writer, nil
	})
}

type analyticsWriter interface {
	Observer() *namely.Observer
	Close() error
	CloseContext(context.Context) error
}

type analyticsStarter func(context.Context, string, stats.Options) (analyticsWriter, error)

func startAnalytics(parent context.Context, path string, opts stats.Options, start analyticsStarter) (analyticsWriter, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	type result struct {
		writer analyticsWriter
		err    error
	}
	ready := make(chan result)
	go func() {
		writer, err := start(ctx, path, opts)
		select {
		case ready <- result{writer, err}:
			// The receiver owns the writer after the handoff.
		case <-ctx.Done():
			if writer != nil {
				_ = writer.Close()
			}
		}
	}()
	select {
	case r := <-ready:
		if err := ctx.Err(); err != nil {
			if r.writer != nil {
				go r.writer.Close()
			}
			return nil, fmt.Errorf("startup abandoned (%w); check the analytics directory and restart serve to record", err)
		}
		return r.writer, r.err
	case <-ctx.Done():
		return nil, fmt.Errorf("startup abandoned (%w); check the analytics directory and restart serve to record", ctx.Err())
	}
}

func runWithOptions(ctx context.Context, args []string, out, errout io.Writer, version string, opts namely.ResolveOptions, start analyticsStarter) int {
	if len(args) == 0 {
		fmt.Fprintln(errout, "usage: namely <validate|lookup|serve|stats|version>")
		return 2
	}
	if args[0] == "version" {
		fmt.Fprintf(out, "executable %s\ncore %s\n", version, coreVersion())
		return 0
	}
	if args[0] == "stats" {
		return runStats(ctx, args[1:], out, errout)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errout)
	config := fs.String("config", "", "profile path")
	address := fs.String("listen", "127.0.0.1:5353", "listener address")
	qtype := fs.String("type", "A", "A or AAAA")
	var analytics serveStats
	if args[0] == "serve" {
		analytics.flags(fs)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *config == "" {
		fmt.Fprintln(errout, "-config is required")
		return 2
	}
	f, err := os.Open(*config)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	p, err := namely.ParseProfile(f)
	_ = f.Close()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	switch args[0] {
	case "validate":
		if fs.NArg() != 0 {
			return 2
		}
		fmt.Fprintln(out, "configuration valid")
		return 0
	case "lookup":
		if fs.NArg() != 1 {
			fmt.Fprintln(errout, "lookup requires a name")
			return 2
		}
		var typ uint16
		switch strings.ToUpper(*qtype) {
		case "A":
			typ = 1
		case "AAAA":
			typ = 28
		default:
			fmt.Fprintln(errout, "type must be A or AAAA")
			return 2
		}
		result, err := namely.NewResolver(p, opts).Resolve(ctx, fs.Arg(0), typ)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintf(out, "name %s\nrcode %d\n", result.Name, result.Rcode)
		for _, a := range result.Addresses {
			fmt.Fprintln(out, a)
		}
		if result.Rcode != 0 {
			return 1
		}
		return 0
	case "serve":
		if fs.NArg() != 0 {
			return 2
		}
		if err := analytics.validate(); err != nil {
			fmt.Fprintln(errout, err)
			return 2
		}
		var observer *namely.Observer
		if analytics.path != "" {
			writer, err := startAnalytics(ctx, analytics.path, analytics.options, start)
			if err != nil {
				fmt.Fprintln(errout, "analytics unavailable:", err)
			} else {
				defer func() {
					shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					if writer.CloseContext(shutdown) != nil {
						fmt.Fprintln(errout, "analytics stopped with an incomplete final flush")
					}
				}()
				observer = writer.Observer()
			}
		}
		resolver := namely.NewResolver(p, opts)
		udp, err := namely.ListenResolverWithObserver("udp", *address, resolver, observer)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		defer udp.Close()
		tcp, err := namely.ListenResolverWithObserver("tcp", udp.Addr(), resolver, observer)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		defer tcp.Close()
		fmt.Fprintln(out, "listening", udp.Addr())
		<-ctx.Done()
		return 0
	default:
		fmt.Fprintln(errout, "unknown command")
		return 2
	}
}

func coreVersion() string {
	const module = "github.com/d1ys3nk0/namely-core"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Path == module && info.Main.Version != "" {
			return info.Main.Version
		}
		for _, dep := range info.Deps {
			if dep.Path == module {
				if dep.Replace != nil {
					return dep.Replace.Version
				}
				return dep.Version
			}
		}
	}
	return "development"
}
