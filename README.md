![Watchkit — Inspect extensions. Review commits. Recognize devices.](docs/watchkit.svg)

# Watchkit

**Protect your code. Inspect your extensions. Know your network.**

![Release candidate 1.1.0-rc.3](https://img.shields.io/badge/release-1.1.0--rc.3-159a85)
![Windows x64](https://img.shields.io/badge/Windows-x64-0078d4)
![Debian amd64](https://img.shields.io/badge/Debian-amd64-a80030)
![Fedora x86_64](https://img.shields.io/badge/Fedora-x86__64-294172)
![Local processing](https://img.shields.io/badge/processing-local-176b65)
![Go](https://img.shields.io/badge/built%20with-Go-00add8)

Watchkit is a privacy-first defensive security toolkit for developers, combining **Git secret scanning**, **browser extension security review**, and **passive local network visibility** in a modern desktop dashboard.

Review potential risks before committing code or installing an extension, and keep track of unfamiliar devices on networks you administer. Watchkit performs its analysis locally. No account, subscription, cloud API, or remote database is required.

> **Release status** — v1.1.0-rc.3 is an unsigned release candidate. Windows x64, Debian amd64 and Fedora x86_64 builds are available. Native Windows and Fedora desktop acceptance and live network validation remain outstanding. See [validation notes](docs/VALIDATION.md).

## Contents

- [Why Watchkit?](#why-watchkit)
- [Features](#features)
- [Download and installation](#download-and-installation)
- [Quick start](#quick-start)
- [Using the terminal](#using-the-terminal)
- [Privacy and security](#privacy-and-security)
- [Architecture](#architecture)
- [Build from source](#build-from-source)
- [Testing and release status](#testing-and-release-status)
- [Project structure](#project-structure)
- [Frequently asked questions](#frequently-asked-questions)
- [Contributing](#contributing)
- [License](#license)

## Why Watchkit?

Security review is easier when it fits naturally into everyday development. Watchkit brings three useful checks together in a single interface.

- **Local-first** — Sensitive inputs can stay on your computer.
- **Graphical workflow** — Choose files, Git folders and network adapters with a few clicks.
- **Transparent findings** — Review the rules, locations and signals behind each result.
- **Real results** — Workspaces begin empty and reports appear after an analysis or observation.
- **Modern interface** — Dark and light themes, keyboard navigation, built-in Help and JSON exports.
- **Portable implementation** — A Go desktop launcher with an embedded web interface and no third-party Go module dependencies.

## Features

| Tool | Purpose | Main features |
| --- | --- | --- |
| **CommitGuard** | Git secret prevention | Staged-change scanning, redacted findings, optional pre-commit blocking |
| **ExtRay** | Browser extension review | Permission analysis, external domain discovery, code-pattern findings, version comparison |
| **NetLantern** | Local network visibility | Passive IPv4 device inventory, known-device lists, service hints, possible HTTP signals |

### CommitGuard — pre-commit secret scanner

Catch likely secrets in staged changes before they enter Git history.

- Scans additions in the Git index across the selected repository.
- Checks common sensitive filenames, including staged `.env` files.
- Detects recognizable credential formats, private-key headers, sensitive assignments, credential-bearing URLs and high-entropy strings.
- Reports file paths, line numbers and matched rules while omitting detected secret values.
- Optionally installs a managed pre-commit hook to block commits with findings or incomplete scans.
- Preserves existing custom hooks. Managed hooks may be inspected or removed.
- Exports machine-readable JSON reports.

Findings require human review. The scanner can miss encoded, split, binary or unfamiliar credentials. It does not scan existing Git history or test whether a key is active.

[CommitGuard documentation](CommitGuard/README.md)

### ExtRay — browser extension security analyzer

Inspect a browser extension package before installing it.

- Supports CRX2, CRX3, XPI and compatible ZIP packages.
- Examines declared permissions, broad host access and external domain references.
- Searches supported text assets for code patterns associated with clipboard access, keyboard event handling and other privacy-sensitive behavior.
- Shows weighted review findings and source locations.
- Compares permission declarations, hosts and rule categories between versions.
- Calculates an input SHA-256 fingerprint where browser support is available.
- Processes archives in a browser worker without executing extension scripts.
- Exports JSON reports.

| Risk review score | Review priority |
| --- | --- |
| 0–24 | Lower |
| 25–59 | Moderate |
| 60–100 | Elevated |

Scores are heuristic indicators. They do not represent a probability of malicious behavior or certify an extension as safe. Static analysis may miss dynamically constructed URLs, obfuscated behavior and runtime activity. Extension signature and publisher verification are outside its scope.

[ExtRay documentation](ExtRay/README.md)

### NetLantern — passive local network monitor

Review the device information already visible to your computer.

- Select a local private IPv4 network adapter.
- Read cached IP and MAC address entries.
- Highlight unfamiliar MAC addresses for review.
- Mark verified devices as known and save or reload a known-device list.
- Optionally listen for mDNS service announcements when permitted.
- Review established TCP connection metadata and possible port 80 activity.
- Import a compatible scheme-only local HTTP log.
- Export the observed device inventory and recent alerts.

Use NetLantern only on networks you own or are authorized to administer. It does not perform active host sweeps, port probing, packet payload capture or device blocking. A new MAC address may belong to a legitimate visitor or a device using MAC randomization. A port 80 signal cannot confirm unencrypted HTTP.

[NetLantern documentation](NetLantern/README.md)

## Download and installation

Choose the appropriate package for your operating system from the release assets or supplied download archive.

| Operating system | Release asset | Architecture |
| --- | --- | --- |
| Windows | `Watchkit-1.1.0-rc.3-Windows-x64.exe` | x86-64 |
| Debian | `watchkit_1.1.0~rc.3-1_amd64.deb` | amd64 |
| Fedora | `watchkit-1.1.0~rc.3-1.x86_64.rpm` | x86_64 |
| Source | `Watchkit-1.1.0-rc.3-source.zip` | Source archive |

### Windows

1. Download the Windows EXE from the matching release.
2. Check the file's SHA-256 digest against the trusted checksum supplied with that build.
3. Open the executable as a standard user.
4. Watchkit launches its local dashboard in your default browser.

Install Git for Windows and make sure Git is available on PATH if you plan to use CommitGuard.

### Debian

Open the DEB file with your desktop software installer, or use the local package:

```bash
sudo apt install ./watchkit_1.1.0~rc.3-1_amd64.deb
```

Open **Watchkit** from your application menu.

### Fedora

Open the RPM file with your desktop software installer, or use the local package:

```bash
sudo dnf install ./watchkit-1.1.0~rc.3-1.x86_64.rpm
```

Open **Watchkit** from your application menu.

[Detailed Linux installation guide](packaging/linux/README.md)

### Requirements

- A supported x86-64 desktop operating system.
- A current Chromium-based browser or Firefox.
- Git for repository scanning.
- On Linux, xdg-utils and either Zenity or KDialog for desktop integration and graphical folder selection.
- Go, Python and Node.js are unnecessary for normal operation of the packaged desktop application. They are used for development, tests and optional standalone tools.

### Verify downloads

On Windows PowerShell:

```powershell
Get-FileHash .\Watchkit-1.1.0-rc.3-Windows-x64.exe -Algorithm SHA256
```

On Linux, when the matching release checksum manifest is available:

```bash
sha256sum -c SHA256SUMS.txt
```

Compare against a trusted manifest from the same build. The packages are unsigned. A matching checksum establishes byte equality against the published digest. It cannot independently authenticate the publisher. Keep operating-system security protections enabled.

## Quick start

Open Watchkit. Select one of the tools from the dashboard.

### Scan a Git project

1. Stage the changes you intend to commit.
2. Open **CommitGuard** and choose the Git project folder.
3. Review the detected rules and affected files.
4. Correct any confirmed secrets, stage the corrections and select **Scan again**.
5. To enable automatic future checks, open **Manage hook** and select **Install hook**.

If a real credential has already been exposed, revoke or rotate it using the provider's process. Review previous Git history separately.

### Inspect a browser extension

1. Obtain the extension package from a source you trust.
2. Open **ExtRay** and select **Open package**.
3. Choose your CRX, XPI or ZIP file.
4. Expand findings and inspect their source locations.
5. Optionally select **Compare versions** to review an earlier package.

### Review the local network

1. Open **NetLantern** and select **Choose adapter**.
2. Select the local network interface you intend to observe.
3. Select **Start monitoring**.
4. Verify unfamiliar addresses independently before marking them known.
5. Use **Known devices** to save or reload a trusted list for that network.

An empty cache is shown as an empty inventory. Cached entries can remain after a device has disconnected.

### Help and controls

| Control | Purpose |
| --- | --- |
| **Help / F1** | Open the integrated documentation |
| **Run system checks** | Check local requirements and diagnostics |
| **Theme switch** | Change between light and dark appearance |
| **Export JSON** | Save the current report |
| **Clear report** | Return to the initial workspace |
| **Power button** | Quit the local session |

The desktop executable opens a browser tab using a local loopback address. Closing the browser tab normally ends the inactive server within about three minutes. Installed hooks and saved files remain on disk.

## Using the terminal

The graphical interface is the main way to use Watchkit. The installed Linux application also supports terminal-based workflows.

From a trusted Git working folder:

```bash
watchkit check
watchkit check --json
watchkit status
```

| Command | Result |
| --- | --- |
| `watchkit check` | Scan staged changes |
| `watchkit check --json` | Produce a structured report |
| `watchkit status` | Inspect the managed hook state |
| `watchkit install` | Install the managed pre-commit hook |
| `watchkit uninstall` | Remove a matching managed hook |

CommitGuard exit codes:

| Code | Meaning |
| --- | --- |
| 0 | No matching rule in the inspected text |
| 1 | One or more findings |
| 2 | Incomplete scan or incorrect use |

Git hooks operate locally and can be bypassed. Use independent review in shared development workflows.

## Privacy and security

Watchkit is designed for defensive security review.

- **No required external service.** Analysis does not require uploading project files, extension packages or network reports.
- **Local session.** The desktop server binds to IPv4 loopback on a random port. A per-launch key and origin checks protect desktop actions.
- **Bounded archive parsing.** ExtRay processes supported archive contents as data and leaves extension scripts inactive.
- **Redacted secret findings.** CommitGuard omits matched line contents and detected values.
- **Passive visibility.** NetLantern uses local operating-system tables and optional mDNS observations.
- **User-controlled export.** Saved reports may contain sensitive paths, filenames, device addresses or host names. Review them before sharing.

Run Watchkit as an ordinary user. Keep local session links private. Recheck known-device lists when changing networks. A malicious local process or compromised browser is outside the protection model.

Watchkit cannot guarantee that code, extensions or networks are secure. Combine its findings with independent security reviews and appropriate organizational controls.

Read [SECURITY.md](SECURITY.md) for responsible use and vulnerability reporting.

## Architecture

```mermaid
flowchart TD
    UI["Desktop dashboard"] --> CG["CommitGuard"]
    UI --> ER["ExtRay"]
    UI --> NL["NetLantern"]
    CG --> GIT["Local Git index"]
    ER --> ARC["Browser worker"]
    NL --> OS["Local network tables"]
```

The application uses Go for the desktop launcher, loopback session, repository scanning and operating-system integration. Its bundled HTML, CSS and JavaScript provide the interface and extension analyzer. Python supports build automation and the optional standalone NetLantern terminal companion.

Linux obtains network observations from local procfs tables. Windows uses IP Helper tables. Device visibility depends on what the operating system exposes to the current user.

## Build from source

Extract the source archive and open its `Watchkit/` project root.

The packaged release uses Go 1.27.5 and Python 3.12. The build scripts regenerate the standalone HTML bundles and embedded application interface.

### Windows x64 executable

With Go and Python installed, run from the repository root:

```bash
python package_release.py
```

The build script creates `dist/Watchkit.exe`, versioned release archives and `dist/SHA256SUMS.txt`. It can cross-compile the Windows executable from Linux, macOS or Windows.

### Debian and Fedora packages

Build on Linux x86-64 with Go, Python 3.10 or newer and desktop-file-utils. Install dpkg-deb for Debian packaging and rpmbuild plus rpmkeys for Fedora packaging.

Build both Linux package formats:

```bash
python3 linux_release.py
```

Build an individual package:

```bash
python3 linux_release.py --format deb
python3 linux_release.py --format rpm
```

Generate the source-only release archive:

```bash
python3 package_release.py --source-only
```

The generated files are placed in the `dist/` folder.

### Browser-only mode

Open [Watchkit.html](Watchkit.html) from the source tree using a current browser. The offline interface supports real extension analysis. The packaged desktop application is required for integrated Git scanning and live network observation.

### GitHub Actions

The repository includes the **Verify and package** workflow at [`.github/workflows/verify.yml`](.github/workflows/verify.yml). With Actions enabled, the workflow can be run through GitHub. Review the test results before distributing artifacts. The workflow does not automatically publish releases.

## Testing and release status

Run the core checks from the source directory with Go, Python, Git and Node.js 22 or newer:

```bash
python build.py
go test ./...
go vet ./...
go -C CommitGuard test ./...
go -C CommitGuard vet ./...
node --test ExtRay/analyzer.test.cjs
python -m unittest discover -s NetLantern -t NetLantern
```

For optional browser integration checks, install Playwright and its Chromium browser:

```bash
python -m pip install playwright
python -m playwright install chromium
python tests/browser.py
```

For the Windows packaged hook test on a Windows test machine:

```powershell
python tests/release_smoke.py dist/Watchkit.exe
```

The project uses disposable Git worktrees, controlled network fixtures and synthetic extension packages for automated tests. These fixtures are never preloaded into the application.

| Verification area | Recorded coverage |
| --- | --- |
| Go and scanner checks | Unit, race and disposable Git repository tests |
| Extension analyzer | Node tests and browser interactions |
| Dashboard | Startup, input, cancellation, errors, themes, clearing and exports |
| Windows package | Cross-compilation, PE metadata, digest and embedded interface |
| Linux packages | DEB/RPM metadata, extracted executables and launcher checks |
| Native desktop acceptance | Windows and Fedora sign-off pending |
| Live network observation | Physical network validation pending |

See [validation notes](docs/VALIDATION.md) for version-specific test evidence and [release checklist](docs/RELEASE.md) for acceptance checks. See [CHANGELOG.md](CHANGELOG.md) for version history.

## Project structure

```text
Watchkit/
├── CommitGuard/             Git scanner and managed hooks
├── ExtRay/                  Extension analyzer and tests
├── NetLantern/              Optional Python terminal companion
├── studio/                  Shared desktop interface and artwork
├── packaging/linux/        Linux launchers and packaging
├── docs/                    Artwork and release documentation
├── tests/                   Browser and integration tests
├── app.go                   Desktop launcher and local session
├── network.go               Shared network metadata handling
├── platform_linux.go        Linux integration
├── platform_windows.go      Windows integration
├── Watchkit.html            Standalone browser dashboard
├── build.py                 Interface build script
├── linux_release.py         Linux package builder
├── package_release.py       Windows and source package builder
├── SECURITY.md              Security and privacy guidance
├── CONTRIBUTING.md          Contribution guidelines
└── README.md                Project documentation
```

## Frequently asked questions

**Does Watchkit require internet access?**  
The core checks run locally and require no internet service. Installing dependencies or obtaining extension packages may require connectivity.

**Will it automatically prevent secret leaks?**  
CommitGuard can block matching staged changes when its optional hook is installed. Its rules have coverage limits and hooks can be bypassed.

**Does ExtRay detect every malicious browser extension?**  
No. It provides a static review of supported package contents and configured risk rules. Human review and publisher verification remain important.

**Is an unfamiliar device an intruder?**  
An unfamiliar address is a signal to investigate. Device identity and malicious intent cannot be established from cached network metadata alone.

**Why is my network inventory empty?**  
Confirm the selected adapter, local permissions and the operating system's neighbor cache. Watchkit does not actively probe the network to populate it.

**How do I update Watchkit?**  
Use the matching new package or executable. Existing CommitGuard hooks keep their private scanner binary. In each repository with a managed hook, remove the old hook and install the updated one through the dashboard.

**How do I uninstall it?**  
First remove managed CommitGuard hooks in each affected repository if you no longer want them. On Windows, quit and remove the portable application. On Debian use `sudo apt remove watchkit`. On Fedora use `sudo dnf remove watchkit`. Previously exported reports and other user-managed files remain.

## Contributing

Contributions that improve defensive detection, usability, accessibility, documentation and platform support are welcome.

1. Read [CONTRIBUTING.md](CONTRIBUTING.md).
2. Make a focused change and add relevant tests.
3. Regenerate the interface if you modified its source.
4. Run the verification checks.
5. Submit a pull request explaining the change, test results and remaining limitations.

When reporting a bug, include the Watchkit version, operating system, reproduction steps and relevant sanitized output. Keep active credentials, session links, private network identifiers and confidential extension files out of public issues.

For security vulnerabilities, follow [SECURITY.md](SECURITY.md) and use a private repository security advisory when available.

## License

The supplied source archive currently contains no license grant for the project. A public repository can be viewed, but permission to copy, modify or redistribute the project should be established through an explicit license from the copyright holder. Review the licensing terms before reusing the code.

---

**If Watchkit helps you review your code, extensions or local network, consider starring the repository and sharing constructive feedback.**
