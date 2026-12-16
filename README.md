# azuscan

An on-demand malware scanner and ransomware monitor for the command line, written in Go. It has no third-party dependencies (standard library only) and builds to a single binary.

> **First things first:** azuscan is not an antivirus. It doesn't run in the background, it doesn't hook into the kernel, and it doesn't replace Windows Defender. It's a tool for inspecting a folder or a disk when you want to, and for watching a folder for signs of ransomware. It's a portfolio project, so treat it as a learning and engineering exercise rather than production security software. The [limitations](#limitations) are spelled out below.

## What it does

**`scan`** walks a folder or a disk, computes the SHA-256 of every file, and checks each hash against a local list of known threats and, optionally, against VirusTotal. Only the hash ever leaves your machine, never the file.

**`watch`** keeps an eye on one or more folders and warns you when the behavior looks like ransomware. It combines three signals:

- **Honeypots:** it creates decoy files in the watched folders. If one is modified or deleted, that's a strong signal.
- **Mass modification:** it counts how many files changed during each check cycle and alerts when the count crosses a threshold.
- **Suspicious extensions:** it flags files with extensions typical of ransomware, such as `.locked`, `.encrypted` or `.wncry`.

## Building

You need Go 1.23 or newer.

```bash
go build -o azuscan ./cmd/azuscan        # Linux / macOS
go build -o azuscan.exe ./cmd/azuscan    # Windows
```

To build the Windows executable from Linux or WSL:

```bash
GOOS=windows GOARCH=amd64 go build -o azuscan.exe ./cmd/azuscan
```

## Using `scan`

```powershell
# scan with the local hash list
azuscan scan C:\Users\you\Downloads --hashlist malware_hashes.txt

# also save a JSON report
azuscan scan C:\Users\you\Downloads --hashlist malware_hashes.txt --json report.json

# skip large files and control parallelism
azuscan scan D:\ --max-mb 256 --workers 8
```

To query VirusTotal as well, pass your API key with `--vt-key` or the `VT_API_KEY` environment variable:

```powershell
$env:VT_API_KEY = "your_key_here"
azuscan scan C:\Users\you\Downloads --hashlist malware_hashes.txt
```

| Flag | Default | What it does |
|---|---|---|
| `--hashlist` | (none) | File with known malicious hashes |
| `--vt-key` | `$VT_API_KEY` | VirusTotal API key |
| `--json` | (none) | Saves the full report to this path |
| `--max-mb` | `512` | Skips files larger than this. `0` disables the limit |
| `--workers` | number of CPUs | How many goroutines hash files at the same time |

A few directories that only get in the way are skipped automatically (`$Recycle.Bin`, `System Volume Information`, `WinSxS`, `node_modules`, `.git`). Symbolic links are not followed, so the scan can't loop forever or wander outside the folder you picked.

### Reading the output

```
Local list: 1 hashes loaded
VirusTotal: inactive (no API key). Using the local list only.
Scan started at: samples
Workers: 8

  [MALICIOUS] samples\sub\example.bin
          [local-list] match in local threat list

── Scan summary ──────────────────────────────────
  Files scanned       : 3
  Clean               : 0
  Suspicious          : 0
  Malicious           : 1
  Read errors         : 0
  Duration            : 0s
```

Every file gets one of these verdicts:

- **MALICIOUS:** the hash is in the local list, or at least 3 VirusTotal engines flagged it as malicious.
- **SUSPICIOUS:** VirusTotal has some detections, but fewer than the threshold for calling it malicious.
- **CLEAN:** VirusTotal knows the file and no engine flagged it.
- **UNKNOWN:** no provider recognizes the hash. This does **not** mean the file is safe, only that there is no information about it. These files count toward the total but don't appear in the summary, which is why, with only the local list, "Clean" usually stays at zero and the numbers don't add up to the total.

The JSON report contains the counters and only the files that deserve attention (suspicious, malicious and errors), so it doesn't eat memory on disks with millions of files:

```json
{
  "started": "2026-12-15T23:49:52Z",
  "finished": "2026-12-15T23:49:52Z",
  "total_files": 3,
  "clean": 0,
  "suspicious": 0,
  "malicious": 1,
  "errors": 0,
  "flagged": [
    {
      "path": "samples/sub/example.bin",
      "sha256": "3258f5db328899943528801af44c0601e72216efe1c0e039eeac81782ffa2ad5",
      "size": 28,
      "verdict": "MALICIOUS",
      "detail": "[local-list] match in local threat list"
    }
  ]
}
```

## Using `watch`

```powershell
azuscan watch C:\Users\you\Documents C:\Users\you\Pictures
azuscan watch D:\data --threshold 15 --poll 1s
```

| Flag | Default | What it does |
|---|---|---|
| `--poll` | `2s` | Interval between checks. Must be greater than zero |
| `--threshold` | `25` | How many modified files in one cycle trigger the mass-modification alert. Minimum 1 |
| `--no-honeypot` | off | Don't create the decoy files |

On startup, `watch` creates three decoy files in every watched folder (`0_AAA_do_not_delete.docx`, `0_important_backup.xlsx` and `~$financial.docx`). The names were picked to show up early in an alphabetical scan, which is how a lot of ransomware walks through folders. If the files already exist, they are left untouched. They stay there after you stop the monitor, so delete them when you no longer need them.

Press `Ctrl+C` to stop. Each honeypot change and each file with a suspicious extension produces a single alert, so the same message doesn't flood the screen every cycle:

```
Honeypots deployed: 3
Watching 2 directory(ies) — press Ctrl+C to stop.
Poll: 2s | Mass-modification threshold: 25 files

[14:32:07] ⚠ HONEYPOT — honeypot was MODIFIED — strong sign of ransomware
           C:\Users\you\Documents\0_AAA_do_not_delete.docx
[14:32:09] ⚠ MASS_MODIFICATION — 31 files modified in 2s — possible mass encryption
[14:32:10] ⚠ SUSPICIOUS_EXTENSION — file has an extension typical of ransomware: .locked
[14:32:11] ⚠ HONEYPOT — honeypot was DELETED — strong sign of ransomware

Watcher stopped.
```

Event kinds are `HONEYPOT`, `MASS_MODIFICATION`, `SUSPICIOUS_EXTENSION` and
`UNKNOWN`.

## Hash list format

One SHA-256 per line, 64 hexadecimal characters. Lines starting with `#` are comments, and anything after a space or tab is ignored, so you can annotate each entry with the threat name. Upper or lower case doesn't matter.

```
# example malware_hashes.txt
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  eicar-test-file
```

That's the hash of the EICAR test file, a harmless string that antivirus products everywhere recognize on purpose. It's handy for checking that everything works. The repository ships with a sample `malware_hashes.txt`.

For a real list, you can use public indicator-of-compromise feeds such as abuse.ch's MalwareBazaar, which exports SHA-256 hashes. Check the feed's license before using it.

## How it works

```
cmd/azuscan/           entry point and subcommands (scan, watch)
internal/walker/       concurrent filesystem traversal
internal/scanner/      SHA-256 hashing with a worker pool
internal/reputation/   reputation providers: local list and VirusTotal
internal/ransomwatch/  honeypots and activity monitor
internal/report/       terminal and JSON output
```

`scan` is a channel pipeline: `walker → scanner → reputation → report`. Each stage runs in goroutines and stages talk to each other through channels, which gives you parallelism with backpressure and no locks scattered around the code.

A few decisions worth explaining:

- **Zero dependencies.** For a security tool, less third-party code means a smaller attack surface and a binary that's easier to audit.
- **Hashing is streamed**, so a multi-gigabyte file is never loaded into memory.
- **The local list is checked first.** VirusTotal is only consulted for files the list doesn't recognize, and if one provider fails, the next one is tried.
- **The VirusTotal client respects the free tier's rate limit** (one request every 15 seconds), caches responses, and stops waiting if you cancel with `Ctrl+C`. A hash VirusTotal doesn't know comes back as UNKNOWN, never as CLEAN.
- **`watch` uses no driver.** It compares file modification times on every cycle, so it works without special privileges.

## Limitations

Read this before trusting the tool:

- **Detection, not prevention.** `watch` warns you after files start changing. Without a kernel driver there is no way to intercept before that. The value is in noticing early and giving you a chance to stop the damage.
- **It doesn't know which process is responsible.** The alert says that files changed, not who changed them.
- **Short bursts can slip through.** Since it polls, fast ransomware can change a lot between two cycles. A smaller `--poll` helps, at the cost of more disk reads.
- **Classification is hash-based.** New malware, or malware that changes with every copy, won't match any list. The natural next step would be looking at file contents, for example with YARA rules.
- **False positives.** Backups, cloud sync and unpacking large archives also modify a lot of files at once and can trigger the mass-modification alert. Tune `--threshold`.
- **The free VirusTotal tier is slow.** At one request every 15 seconds you can't scan thousands of files online. Use the local list for large scans and VirusTotal for looking at specific files.
- **`watch` is slow to start on huge folders**, because it first records the state of every file. On a documents folder you won't notice.
- **It hasn't been tested against real ransomware.** The tests simulate the behavior (files being created, changed and deleted), but no real sample was ever used.

## Tests

```bash
go test ./... -cover
```

The suite covers filesystem traversal, hashing, the reputation providers (VirusTotal is tested against a fake HTTP server, so no network is needed) and the ransomware monitor. Coverage sits around 87% to 98% in the packages that have tests. GitHub Actions runs `gofmt`, `go vet` and `go test -race` on every push.

## What's next

1. YARA rules, to detect by structure and not only by hash.
2. Automatic updates of the hash list from public feeds.
3. Safe quarantine: move instead of delete, with a reliable allowlist.
4. Show the count of unknown files in the scan summary.
5. Native Windows notifications (toast) in `watch`.

## License

MIT. See [LICENSE](LICENSE).
