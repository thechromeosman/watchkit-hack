# Validation for 1.1.0-rc.3

## Dashboard regression checks

The Chromium suite verifies that the built page contains none of the prior preloaded reports. It checks first launch, reload, navigation, cancellation, failed inputs, an empty neighbor cache, report clearing and JSON export. The analyzer runs in a worker on selected test archives. Network success, failure, empty and adapter-switching cases use controlled inputs. Linux browser tests also exercise the actual compiled Git scanner on a disposable staged worktree. The launch and folder dialogs are simulated. The build sandbox restricts network adapter enumeration. A live inventory could not be verified there. A denied request must display an access message and leave the initial inventory empty.

The Windows x64 target is cross-compiled. Packaging checks its GUI subsystem, version, SHA-256 digest and the full dashboard embedded in the executable. This is not a native Windows runtime test. Native Windows and Fedora desktop acceptance is pending.

## 1.1.0-rc.2 Linux x86-64

Both unsigned package formats were built on Debian 13. We checked the RPM digest, DEB package metadata, extracted files, application launcher metadata and embedded dashboard. Both extracted executables ran in the Debian environment. The desktop test opened Chromium with a test handoff and used a simulated folder picker. Staged-file scanning, Git hook installation, removal, redaction and loopback shutdown ran against a real temporary Git repository. Network parser tests used synthetic fixtures. No full Fedora desktop, graphical package installation, live device inventory or native desktop dialog was tested.

## Earlier Windows candidate 1.1.0-rc.1

**Release status** — Windows x64 candidate, unsigned. Native Windows sign-off remains open. A browser-based interface is included in the executable.

| Area | Evidence | Scope |
| --- | --- | --- |
| Desktop and Git | Go tests, race detector and a compiled integration test in a temporary Git worktree | Linux host. Redacted sample, child folder, UTF-8 filenames, CRLF content, oversized input, hook installation and removal. |
| Extension analyzer | Node tests plus Chromium interactions | Synthetic CRX envelopes, ZIP/XPI fixtures, malformed inputs, checksums, score differences, filtering and export. No certification of extension safety. |
| Device metadata | Go fixture tests and Python terminal tests | Synthetic Windows rows, service hints, filtered adapters, trust changes and alert deduplication. No live network or personal data was used. |
| Randomized inputs | 140,259 mDNS parser executions and 133,637 Windows table parser executions | Six seconds per target on the build host. This cannot establish complete correctness. |
| Dashboard | Chromium tests with the actual loopback server | Real session checks and process diagnostics, four viewport widths, themes, Help and shutdown. Windows UI calls and network selections used simulated responses. |
| Build | Cross-compilation for AMD64 with the Windows GUI subsystem | The release script verifies executable metadata and embedded HTML. SHA256SUMS.txt describes the executable in the same package. |

## Still required for Windows sign-off

The included GitHub workflow runs Go tests, real read-only Windows API checks, the packaged hook in an isolated repository and Chromium against the Windows executable. It does not publish releases. The manual checklist in [RELEASE.md](RELEASE.md) covers native picker interaction, default-browser launch and adapter observations. Do not represent these as completed until they run on a Windows machine.

## Repeat the local checks

Run these commands in the repository root using Go, Python, Git and Node. The race detector requires a C compiler. The optional browser test uses Playwright and its Chromium installation.

```sh
python build.py
go test -race ./...
go -C CommitGuard test -race ./...
go vet ./...
go -C CommitGuard vet ./...
go test -run='^$' -fuzz=FuzzServiceHints -fuzztime=6s .
go test -run='^$' -fuzz=FuzzLocalTables -fuzztime=6s .
python -m unittest discover -s NetLantern -t NetLantern
node --test ExtRay/analyzer.test.cjs
python package_release.py
python tests/browser.py
```

On Windows, also run `python tests/release_smoke.py dist/Watchkit.exe`. On another operating system, run the same smoke test against a native build of the shared application. Never log a live local session link.
