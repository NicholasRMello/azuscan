package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/NicholasRMello/azuscan/internal/ransomwatch"
)

func runWatch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	poll := fs.Duration("poll", 2*time.Second, "interval between checks; must be greater than zero")
	threshold := fs.Int("threshold", 25, "modified files per cycle that trigger a mass-modification alert; minimum 1")
	noHoneypot := fs.Bool("no-honeypot", false, "do not create decoy files")
	flagArgs, posArgs := splitArgs(args, map[string]bool{"no-honeypot": true})
	fs.Parse(flagArgs)

	if *poll <= 0 {
		return fmt.Errorf("--poll must be greater than zero (got %s)", *poll)
	}
	if *threshold < 1 {
		return fmt.Errorf("--threshold must be at least 1 (got %d)", *threshold)
	}

	if len(posArgs) < 1 {
		return fmt.Errorf("provide one or more directories to watch. Example: azuscan watch C:\\Users\\you\\Documents")
	}
	dirs := posArgs

	cfg := ransomwatch.DefaultConfig(dirs)
	cfg.PollInterval = *poll
	cfg.MassThreshold = *threshold

	var honeypots []ransomwatch.Honeypot
	if !*noHoneypot {
		hps, err := ransomwatch.DeployHoneypots(dirs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		} else {
			honeypots = hps
			fmt.Printf("Honeypots deployed: %d\n", len(hps))
		}
	}

	fmt.Printf("Watching %d directory(ies) — press Ctrl+C to stop.\n", len(dirs))
	fmt.Printf("Poll: %s | Mass-modification threshold: %d files\n\n", *poll, *threshold)

	events := ransomwatch.Watch(ctx, cfg, honeypots)

	for {
		select {
		case <-ctx.Done():
			fmt.Println("Watcher stopped.")
			return nil
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			ts := ev.Time.Format("15:04:05")
			fmt.Printf("[%s] ⚠ %s — %s\n", ts, ev.Kind, ev.Message)
			if ev.Path != "" {
				fmt.Printf("           %s\n", ev.Path)
			}
			// This is where a future version could trigger an action:
			// stop the responsible process, notify the user via toast, etc.
		}
	}
}
