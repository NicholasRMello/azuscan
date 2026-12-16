package main

import "strings"

// splitArgs separates flags from positional arguments to support the
// "<positional> [flags]" order, which the standard flag.FlagSet does not support.
//
// boolFlags lists flags that do not consume the next argument as a value
// (e.g. "no-honeypot"). Flags using -flag=value work without being listed.
func splitArgs(args []string, boolFlags map[string]bool) (flagArgs, posArgs []string) {
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			posArgs = append(posArgs, a)
			i++
			continue
		}
		flagArgs = append(flagArgs, a)
		name := strings.TrimLeft(a, "-")
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			// -flag=value: self-contained; does not consume the next argument.
			i++
			continue
		}
		if boolFlags[name] {
			// Boolean flag: does not consume the next argument.
			i++
			continue
		}
		// Value flag: consumes the next argument.
		if i+1 < len(args) {
			flagArgs = append(flagArgs, args[i+1])
			i += 2
		} else {
			i++
		}
	}
	return
}
