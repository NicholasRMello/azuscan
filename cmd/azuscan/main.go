// azuscan — on-demand malware scanner and ransomware monitor.
//
// Usage:
//
//	azuscan scan  <path> [flags]   scans a directory or disk
//	azuscan watch <path> [flags]   monitors ransomware in real time
//
// No external dependencies (standard library only).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	// Ctrl+C cancels the context, allowing long scans to stop gracefully.
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "scan":
		if err := runScan(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "watch":
		if err := runWatch(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `azuscan — malware scanner + ransomware monitor

Usage:
  azuscan scan  <path> [flags]   scans files by reputation (hash)
  azuscan watch <path> [flags]   detects ransomware (honeypots + activity)

Run 'azuscan scan -h' or 'azuscan watch -h' for the flags of each command.

Default workers: %d (number of CPUs)
`, runtime.NumCPU())
}
