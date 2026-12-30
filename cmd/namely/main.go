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
	args := os.Args[1:]
	if len(args) >= 2 && args[0] == "stats" && args[1] == "watch" {
		done := make(chan int, 1)
		go func() { done <- cli.Run(ctx, args, os.Stdout, os.Stderr, version+" (revision "+revision+")") }()
		select {
		case code := <-done:
			os.Exit(code)
		case <-ctx.Done():
			os.Exit(0)
		}
	}
	os.Exit(cli.Run(ctx, args, os.Stdout, os.Stderr, version+" (revision "+revision+")"))
}
