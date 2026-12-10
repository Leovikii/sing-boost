package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

const usage = `Usage: tcp-boost <command> [options]

  serve    Start a test endpoint
  test     Measure network throughput
  apply    Apply a test report
  restore  Restore settings on this device
  compare  Compare before, candidate and restored reports
  identity Show the controlled device certificate fingerprint
  version  Show the version

Without arguments, open the interactive controller.
Use 'tcp-boost <command> -h' for options.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		if interactiveTerminal() {
			if err := resumeApplyRecoveries(); err != nil {
				return err
			}
			return runTUI(ctx)
		}
		_, err := io.WriteString(os.Stdout, usage)
		return err
	}
	switch args[0] {
	case "serve":
		return serveCommand(ctx, args[1:])
	case "test":
		config, err := parseTest(args[1:])
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := resumeApplyRecoveries(); err != nil {
			return err
		}
		return runTestCommand(ctx, config)
	case "apply":
		return applyCommand(ctx, args[1:])
	case "restore":
		if len(args) != 3 || args[2] != "--confirm" {
			return errors.New("use restore POINT --confirm")
		}
		return restoreSettings(ctx, args[1])
	case "recover-settings":
		if len(args) != 2 {
			return errors.New("invalid restore point")
		}
		return recoverSettings(args[1])
	case "recover-transaction":
		if len(args) != 2 {
			return errors.New("invalid transaction recovery request")
		}
		return recoverApplyTransaction(ctx, args[1])
	case "compare":
		return compareCommand(args[1:])
	case "recover":
		if len(args) != 3 {
			return errors.New("invalid recovery request")
		}
		return recoverTrial(args[1], args[2])
	case "identity":
		return printIdentity()
	case "version", "--version":
		fmt.Println("tcp-boost", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	return nil
}
