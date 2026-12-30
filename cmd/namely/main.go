package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/d1ys3nk0/namely-core/cli"
)

var version = "development"
var revision = "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.RunProcess(ctx, os.Args[1:], os.Stdout, os.Stderr, version+" (revision "+revision+")"))
}
