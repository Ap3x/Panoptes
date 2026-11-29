# PanoptesBundle (telemetry bundles)

Records what Panoptes logged during a test, packages it with everything needed to read it, and
writes one zip a kernel or rule developer can work from without access to the machine: tune the
driver's and the hooks' events, or tune the [detector's rules](../../README.md) against a real
capture.

```
record   capture while it runs (for -duration, until Ctrl+C, or while a command runs), then package
package  bundle a window of events that is already in the logs
replay   run the bundled rules, or your own, over a bundle and compare with its baseline
inspect  check a bundle's checksums and summarize its manifest
```

The CMake build puts `PanoptesBundle.exe` in `bin\<config>` with the detector. The MSI installs it
in `tools\`, and the KDNET target package puts it next to `PanoptesService.exe`. Either way it
finds the install folder (rules, configuration, binaries) on its own. Without a build, run it with
`go run ./tools/bundle` from `src/detector`.

## Recording

Run it elevated on the machine running Panoptes (the logs in `C:\ProgramData\Panoptes\Logs` are
only readable by administrators). Record only on a lab or test machine.

```powershell
# Record while a sample runs, note what it should trigger
PanoptesBundle.exe record -note "early bird APC PoC" -expect early_bird_apc -- C:\samples\earlybird.exe

# Record for 10 minutes (Ctrl+C stops early)
PanoptesBundle.exe record -duration 10m -out C:\bundles\idle-baseline.zip

# Package what is already logged
PanoptesBundle.exe package -last 30m
PanoptesBundle.exe package -from 2026-11-29T14:00:00Z -to 2026-11-29T14:20:00Z
```

`record` notes where `pano.log` and `detection.log` end, waits, then takes exactly the lines
written after that (across rotations), plus `-grace` (3s) for hook events, which arrive about a
second late. `package` selects by event `Time` instead. Both add context: the `ProcessCreated` of
each process the window names (`PID`, `ParentPID`, `TargetProcessId`, `CreatorPID`) that started
up to `-context` (24h) earlier and was still running, so `sequence by` rules whose first step is
the process start still match, and every process has its image and command line.

| Flag | Default | |
|------|---------|-|
| `-out` | `panoptes-telemetry-<start UTC>.zip` | bundle to write |
| `-note`, `-expect` | | free text, and the rules that should fire; both go in the manifest, and `replay` checks `-expect` |
| `-logs` | `%ProgramData%\Panoptes\Logs` | |
| `-install`, `-rules`, `-config` | the install folder, its `rules\` and `panoptes.config` | what to bundle as the rules and the configuration |
| `-context` | `24h` | how far back to look for the window's processes |
| `-keep-names` | off | keep user and computer names (see Redaction) |
| `-no-replay` | off | skip the baseline replay |
| `-commit` | the commit the tool was built from | Panoptes commit to record |

## What a bundle holds

```
manifest.json                 self-description, below
events/pano.ndjson            the captured pano.log lines, in log order (context lines first)
detections/detection.ndjson   what PanoptesDetector matched live during the window
detections/replay.ndjson      what the bundled rules match on replay: the baseline
rules/*.yaml                  the rules installed at the time
config/panoptes.config        the service configuration (its exclusions decide what was logged)
README.txt                    how to use the bundle
SHA256SUMS                    checksums of every other file
```

`manifest.json`:

| Key | |
|-----|-|
| `format`, `format_version` | `panoptes-telemetry-bundle`, `1` |
| `tool` | PanoptesBundle version, commit, Go version |
| `panoptes` | version, commit (and whether the tree was modified), SHA-256 and file version of the installed service, detector, container, hook DLLs and driver (the install copy and the loaded `System32\drivers\Panoptes\Panoptes.sys`), the minifilter service's state, start type and altitude |
| `os` | product, display version, full build with UBR, BuildLabEx, edition, architecture, and code integrity: test signing, debug mode, HVCI |
| `capture` | mode, start and end (UTC), duration, first and last `Seq`, first and last event time, context count, note, expected rules, the recorded command's name and exit code |
| `providers` | where each `source` comes from: the driver (`\\.\Panoptes` inverted-call IOCTL), the hook DLL (ETW `Panoptes.Hook` `{d9aa2fdd-2853-4a97-a42f-e77e42921704}`), the service, the detector |
| `event_counts` | total, by event, by source, context by event |
| `schema` | for each event name in the capture: its source, count, and every field with the JSON types seen |
| `rules` | each rule file's SHA-256 and rule names |
| `detections` | live detections by rule, and the baseline replay by rule |
| `redaction` | the redaction rules applied and how often each fired, never the values |
| `files` | path, size and SHA-256 of each file |

## Redaction

Bundles leave the machine, so the tool always removes secrets before writing:

- Command lines, registry data, paths and URLs: values after password, token, key or secret flags
  and `key=value` pairs (`--password x`, `-Token x`, `/pass:x`, `Password=...;`), `net user`/`net
  use`, `psexec -p`, `schtasks /rp`, `sqlcmd -P`, `ConvertTo-SecureString`, credentials in URLs,
  `Authorization` and bearer headers, JWTs, AWS, GitHub, Slack and Azure keys, private key blocks.
  The flag or key name stays, so rules that look for it still match; only the value becomes
  `[REDACTED]`.
- `RegistrySetValue` events for secret-looking value names (`DefaultPassword`, `*Token*`, ...) and
  for LSA secret and SAM keys lose `Data` and `DataHex`; `DataSize` stays.
- User names in profile paths become `user1`, `user2`, ... (the same user always gets the same
  pseudonym), and the computer and domain names become `HOST` and `DOMAIN`. `-keep-names` turns
  this off; secret redaction cannot be turned off.
- `record` keeps only the program name of `-- command`, not its arguments.
- Nothing else is read: not the scan database, the quarantine, the registry beyond the build and
  driver service values, or environment variables.

Pattern redaction cannot find every secret (a password passed as a bare positional argument looks
like any other word). Look through `events/pano.ndjson` before sharing a bundle outside the lab.

## Using a bundle

```powershell
cd src\detector
go run ./tools/bundle inspect C:\bundles\b.zip               # checksums, build, counts
go run ./tools/bundle replay C:\bundles\b.zip                # bundled rules: should equal the baseline
go run ./tools/bundle replay -rules rules C:\bundles\b.zip   # your working copy of the rules
```

`replay` prints the matches as NDJSON (or to `-out`) and then a table of each rule's live,
baseline and current match count, marking changed rules and expected rules that did not match.
It exits with 3 when an expected rule did not match, so it can gate a rule change in a script. It
runs the rules exactly as `PanoptesDetector -replay` does, with the same `-reorder` and
`-tolerance`. The extracted `events\pano.ndjson` also works with the detector directly:

```powershell
PanoptesDetector.exe -rules rules -replay events\pano.ndjson
```

Every event keeps its `Seq`, so `EventSequences` in the detections and the replay name lines of
`events/pano.ndjson`. See [labeled data](../../README.md#event-sequence-numbers-and-labeled-data).

## Tests

`go test ./tools/bundle` (from `src/detector`) builds bundles from a synthetic log: time and
record windows across a rotation, context selection, redaction and pseudonymization, the manifest,
the baseline replay, and tampering detection.
