// Package walker concurrently traverses the filesystem,
// emitting paths of discovered files on a channel. It is the shared
// foundation for the on-demand scanner and (potentially) other modules.
package walker

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FileInfo contains the minimum information needed about each discovered file.
type FileInfo struct {
	Path string
	Size int64
}

// Options controls scan behavior.
type Options struct {
	// SkipDirs are directory names to skip entirely (do not descend into them).
	// Ex.: "node_modules", "$Recycle.Bin", "Windows\\WinSxS".
	SkipDirs []string
	// MaxSize skips files larger than this (in bytes). 0 = no limit.
	// Useful because hashing an 8GB .iso is rarely worthwhile.
	MaxSize int64
	// FollowSymlinks: false by default to avoid loops and leaving the requested scope.
	FollowSymlinks bool
}

// Walk traverses root and sends each regular file on <-out.
// The channel is closed when the scan finishes or the context is canceled.
// Permission errors on individual files/directories are ignored
// (common on Windows disks) and counted via the errs channel.
func Walk(ctx context.Context, root string, opts Options) (<-chan FileInfo, <-chan error) {
	out := make(chan FileInfo, 256)
	errs := make(chan error, 64)

	skip := make(map[string]struct{}, len(opts.SkipDirs))
	for _, d := range opts.SkipDirs {
		skip[strings.ToLower(d)] = struct{}{}
	}

	go func() {
		defer close(out)
		defer close(errs)

		walkFn := func(path string, d fs.DirEntry, err error) error {
			// Respect cancellation.
			select {
			case <-ctx.Done():
				return filepath.SkipAll
			default:
			}

			if err != nil {
				// Error accessing this path (permissions, etc.). Report it and continue.
				select {
				case errs <- err:
				default: // Do not block if no one is reading errors.
				}
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			if d.IsDir() {
				if _, skipped := skip[strings.ToLower(d.Name())]; skipped {
					return filepath.SkipDir
				}
				return nil
			}

			// Only regular files (ignore devices, pipes, sockets).
			if !d.Type().IsRegular() {
				return nil
			}

			info, err := d.Info()
			if err != nil {
				return nil
			}

			if opts.MaxSize > 0 && info.Size() > opts.MaxSize {
				return nil
			}

			select {
			case out <- FileInfo{Path: path, Size: info.Size()}:
			case <-ctx.Done():
				return filepath.SkipAll
			}
			return nil
		}

		// WalkDir does not follow symlinks by default — exactly what we want.
		if err := filepath.WalkDir(root, walkFn); err != nil {
			select {
			case errs <- err:
			default:
			}
		}
	}()

	return out, errs
}

// DefaultSkipDirs returns directories that are generally not worth scanning
// on Windows (or that cause noise or slowness).
func DefaultSkipDirs() []string {
	return []string{
		"$Recycle.Bin",
		"System Volume Information",
		"WinSxS",
		"node_modules",
		".git",
		"$WinREAgent",
	}
}

// IsAccessible quickly checks whether a path can be opened.
func IsAccessible(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}
