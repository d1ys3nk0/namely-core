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

	namely "github.com/d1ys3nk0/namely-core"
)

// Run executes a portable command. version identifies the embedding executable.
func Run(ctx context.Context, args []string, out, errout io.Writer, version string) int {
	return RunWithOptions(ctx, args, out, errout, version, namely.ResolveOptions{})
}

// RunWithOptions executes commands with transient resolver options.
func RunWithOptions(ctx context.Context, args []string, out, errout io.Writer, version string, opts namely.ResolveOptions) int {
	if len(args) == 0 {
		fmt.Fprintln(errout, "usage: namely <validate|lookup|serve|version>")
		return 2
	}
	if args[0] == "version" {
		fmt.Fprintf(out, "executable %s\ncore %s\n", version, coreVersion())
		return 0
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errout)
	config := fs.String("config", "", "profile path")
	address := fs.String("listen", "127.0.0.1:5353", "listener address")
	qtype := fs.String("type", "A", "A or AAAA")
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
		resolver := namely.NewResolver(p, opts)
		udp, err := namely.ListenResolver("udp", *address, resolver)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		defer udp.Close()
		tcp, err := namely.ListenResolver("tcp", udp.Addr(), resolver)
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
