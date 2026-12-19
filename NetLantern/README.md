# NetLantern

Use the desktop app for click-based observation or run the optional Python 3.10+ terminal companion. The desktop app implements its own equivalent in Go and does not require Python.

## Dashboard

Select an adapter on a network you own or administer. Enable mDNS only when permitted. Verify each device independently before selecting **Mark known**. Use **Known devices** to save or import a list for that network. Report exports include recent alerts, so clearing a log removes live signals but previous alerts can remain in the history.

Linux reads local metadata from /proc/net/arp and /proc/net/tcp. Windows reads the corresponding tables through IP Helper. It filters entries by adapter index and connections by the selected local IPv4. The in-memory known list is isolated by that pair. Verify it after moving between networks, since the same adapter and address can recur. It checks local TCP connection metadata, optionally listens for mDNS announcements, and associates broad service categories with already cached addresses. No active host sweep, port probing, packet capture driver, HTTP payload collection, or device blocking is included. A new address may be a randomized MAC, a visitor or a changed device. A cached entry can remain after the device disconnects.

**TCP 80?** indicates a local connection with port 80 at either endpoint. Some HTTP uses other ports, and some port 80 traffic uses other protocols. To supply a separate HTTP signal, import a local application's scheme-only JSON Lines log through **HTTP log**. It should contain one object per line as in **http.example.ndjson**. Only matching cached peers are displayed. These are historical log entries. Clear old data before changing networks. Never import cookies, request bodies or headers.

## Optional terminal dashboard

```powershell
python netlantern.py demo
python netlantern.py demo --json
```

For live mode use the chosen adapter's local private IPv4 on Windows, or its interface name on Linux and macOS. Replace the example values with your own adapter information. Only observe authorized networks.

```powershell
python netlantern.py watch --interface 192.168.4.2 --once
python netlantern.py watch --interface 192.168.4.2 --known known.example.json --mdns 192.168.4.2
```

On Linux or macOS the equivalent format is `python3 netlantern.py watch --interface en0` with the correct adapter name. The optional `--mdns` value must be the address of that same adapter. Press Ctrl+C to stop. Use `--json` for line-delimited snapshots, `--interval 5` for five-second intervals, and `--http-events` for a local metadata file. The CLI reads the last 64 KiB on each refresh. The dashboard imports up to 1 MiB at a time.

## Limits

IPv4 only, restricted to private and link-local ranges. Vendor identification, reachability, owner identity and intrusions cannot be established from this data. Short TCP connections can be missed. OS language and output differences can affect parsing. Announcements may be absent or inaccurate. A firewall or an existing listener can prevent mDNS service hints.

[Windows IP neighbor table](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getipnettable) · [Windows TCP table](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-gettcptable) · [Windows ARP](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/arp) · [Windows netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat) · [Multicast DNS](https://www.rfc-editor.org/rfc/rfc6762.html)
