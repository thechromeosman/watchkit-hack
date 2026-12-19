# Watchkit on Fedora and Debian

These local packages are for **x86-64** desktop systems. Both packages install the same statically linked Go executable, an applications-menu launcher, icon, manual and local documentation. They contain no post-install scripts or background service. Installing the system package needs normal package-manager privileges. Run the app as an ordinary user.

## Install

Open the downloaded package in the desktop software installer or run the matching command from the download folder. Review the package and dependencies before accepting. The local packages are unsigned.

**Fedora**

```sh
sudo dnf install ./watchkit-1.1.0~rc.3-1.x86_64.rpm
```

**Debian**

```sh
sudo apt install ./watchkit_1.1.0~rc.3-1_amd64.deb
```

## Open and use

Select **Watchkit** from Applications or run `watchkit`. The local dashboard opens in the default web browser. Select **Help → Run system checks**. The desktop package requires Git, xdg-utils and either Zenity or KDialog. Use a current Chromium or Firefox browser. There is no Python, Go or Node runtime dependency.

- **ExtRay** reads extension files inside the browser. A score is a review aid. It cannot certify an extension as safe.
- **CommitGuard** opens a native folder chooser for a trusted Git worktree. Stage edits before checking. Automatic blocking requires the separate **Manage hook → Install hook** action. Binary patches and prior history are outside the scan.
- **NetLantern** reads the Linux IPv4 neighbor cache and established TCP metadata for the selected interface. Only use it on an authorized network. It sends no discovery probes. Service hints require optional multicast access and may be unavailable. Port 80 is only a possible HTTP signal. An unlisted device may be legitimate.

Keep local session links and exports private. The power icon stops the local session. For a terminal-only check use `watchkit check` in a project. For a private browser link on this machine use `watchkit --local-server`. No browser is opened in that mode. If the address is unreachable, open the link from the same machine without a proxy. Missing desktop components, restricted procfs, or a sandbox can limit features. Do not elevate the app or turn off system protections to work around a restriction.

## Update or remove

Installed hooks sit in each repository's Git directory. They keep a private executable copy so that a package upgrade or removal cannot silently change a project's hook. Use **Manage hook → Remove hook** before removing the app, or remove and reinstall the hook after an upgrade. Use `sudo dnf remove watchkit` on Fedora or `sudo apt remove watchkit` on Debian to remove the package.
