package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/NicholasRMello/azuscan/internal/report"
	"github.com/NicholasRMello/azuscan/internal/reputation"
	"github.com/NicholasRMello/azuscan/internal/scanner"
	"github.com/NicholasRMello/azuscan/internal/walker"
)

func runScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	workers := fs.Int("workers", runtime.NumCPU(), "number of hashing goroutines")
	maxMB := fs.Int64("max-mb", 512, "skip files larger than this (MB); 0 = no limit")
	localList := fs.String("hashlist", "", "file with known malicious hashes (one per line)")
	vtKey := fs.String("vt-key", os.Getenv("VT_API_KEY"), "VirusTotal API key (or VT_API_KEY environment variable)")
	jsonOut := fs.String("json", "", "save the JSON report to this path")
	flagArgs, posArgs := splitArgs(args, nil)
	fs.Parse(flagArgs)

	if len(posArgs) < 1 {
		return fmt.Errorf("provide a path to scan. Example: azuscan scan C:\\")
	}
	root := posArgs[0]

	// ── Set up reputation providers (order matters: local first) ──
	var providers []reputation.Provider

	ll, err := reputation.NewLocalList(*localList)
	if err != nil {
		return fmt.Errorf("loading hash list: %w", err)
	}
	providers = append(providers, ll)
	if *localList != "" {
		fmt.Printf("Local list: %d hashes loaded\n", ll.Count())
	}

	if *vtKey != "" {
		vt := reputation.NewVirusTotal(*vtKey,
			reputation.WithInterval(15*time.Second))
		providers = append(providers, vt)
		fmt.Println("VirusTotal: active (free tier — 1 request every 15s)")
	} else {
		fmt.Println("VirusTotal: inactive (no API key). Using the local list only.")
	}

	var maxSize int64
	if *maxMB > 0 {
		maxSize = *maxMB * 1024 * 1024
	}

	fmt.Printf("Scan started at: %s\n", root)
	fmt.Printf("Workers: %d\n\n", *workers)

	// ── Pipeline: walker → hash → reputation → report ──
	wOpts := walker.Options{
		SkipDirs: walker.DefaultSkipDirs(),
		MaxSize:  maxSize,
	}
	files, walkErrs := walker.Walk(ctx, root, wOpts)
	results := scanner.HashStage(ctx, files, *workers)

	// Drain walker errors in the background (count them without cluttering the output).
	go func() {
		for range walkErrs {
		}
	}()

	sum := report.NewSummary()

	for r := range results {
		entry := report.Entry{
			Path:   r.Path,
			SHA256: r.SHA256,
			Size:   r.Size,
		}

		if r.Verdict == scanner.VerdictError {
			entry.Verdict = "ERROR"
			entry.Detail = r.Detail
			sum.Add(entry)
			continue
		}

		// Query providers until one returns a verdict other than "unknown".
		verdict := reputation.Unknown
		detail := ""
		for _, p := range providers {
			rep, err := p.Lookup(ctx, r.SHA256)
			if err != nil {
				continue // Provider failed; try the next one.
			}
			if rep.Verdict != reputation.Unknown {
				verdict = rep.Verdict
				detail = fmt.Sprintf("[%s] %s", p.Name(), rep.Detail)
				break
			}
		}

		entry.Verdict = translateVerdict(verdict)
		entry.Detail = detail
		sum.Add(entry)
		report.PrintLive(os.Stdout, entry)
	}

	sum.Finish(os.Stdout)

	if *jsonOut != "" {
		f, err := os.Create(*jsonOut)
		if err != nil {
			return fmt.Errorf("criando JSON: %w", err)
		}
		defer f.Close()
		if err := sum.WriteJSON(f); err != nil {
			return err
		}
		fmt.Printf("\nJSON report saved to: %s\n", *jsonOut)
	}

	return nil
}

func translateVerdict(v reputation.Verdict) string {
	switch v {
	case reputation.Clean:
		return "CLEAN"
	case reputation.Suspicious:
		return "SUSPICIOUS"
	case reputation.Malicious:
		return "MALICIOUS"
	default:
		return "UNKNOWN"
	}
}
