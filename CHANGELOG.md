# 1.1.0-rc.3

- Removed preloaded extension, repository and network reports from the application. Each tool starts with a prompt for local input. Clearing a report returns to that prompt.
- Added the version to the dashboard, check times to Git results and adapter details and timestamps to network reports. The radar moves only during active observation after a snapshot arrives.
- Report actions wait for data. A missing adapter or a failed scan cannot create a report. An empty network snapshot shows an explicit empty inventory.
- Added browser tests for startup, canceled input, errors, exports, clearing and switching adapters. The Windows package opens through the executable, with standalone HTML kept in the source archive.

# 1.1.0-rc.2

- Added Fedora RPM and Debian DEB packages for Intel and AMD 64-bit desktops. Both ship the same statically linked program, launcher, scalable icon and manual.
- Added Linux XDG browser launch, native Zenity and KDialog folder selection, and desktop diagnostics.
- Added passive Linux cache parsing and selected-address filtering for established TCP signals. Metadata tests use synthetic data.
- Added terminal help and version output, Linux build scripts, source-only packaging and a packaged Git and browser test.

# 1.1.0-rc.1

## Fixes

- CommitGuard checks all staged additions when launched inside a subfolder. Quoted passwords containing spaces now match. Truncated Git hunks cause an incomplete result instead of a pass.
- The app shows hook status and protects existing hooks. A managed hook can still be removed after a failed scan.
- NetLantern now reads Windows IP Helper tables directly. Trust lists and service hints are scoped by adapter and address. Switching views closes the listener even if a Git check is in progress.
- ExtRay checks archive boundaries before decompression, validates streamed data descriptors and catches invalid permission lists. Wildcard declarations appear in the domain view.

## Usability and verification

- Help now includes **Run system checks**. The desktop checks look for Git and Windows functions and run a synthetic scanner check. They do not collect device names or open a repository.
- Extension reports show the filename and a SHA-256 fingerprint where available. The dashboard can identify identical versions by their actual package bytes.
- The browser allows bundled scripts using content hashes. The local server requires its launch key and exact origin for desktop actions.
- Browser, CLI, race, malformed-input, and Windows-specific tests are included. See the validation notes for coverage and remaining limits.

## Updating

Extract to a new folder and open Watchkit.exe. A previously installed CommitGuard hook keeps its own checker. To refresh it, open the trusted repository and remove the old managed hook, then install the new one. Watchkit preserves custom or modified hooks.
