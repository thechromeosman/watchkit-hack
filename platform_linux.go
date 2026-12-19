package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func hide(*exec.Cmd)  {}
func graphical() bool { return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" }

// A folder is chosen by a native desktop process. The browser cannot send a
// filesystem path for the backend to read, and no shell handles the result.
func selectDialog() string {
	names := []string{"zenity", "kdialog"}
	if strings.Contains(strings.ToLower(os.Getenv("XDG_CURRENT_DESKTOP")), "kde") {
		names[0], names[1] = names[1], names[0]
	}
	for _, n := range names {
		if _, e := exec.LookPath(n); e == nil {
			return n
		}
	}
	return ""
}
func pickFolder() (string, error) {
	if !graphical() {
		return "", errors.New("The folder picker requires a local desktop session. Run watchkit check from the repository in a terminal instead.")
	}
	title := "Choose a trusted Git working folder for CommitGuard"
	var cmd *exec.Cmd
	switch selectDialog() {
	case "zenity":
		cmd = exec.Command("zenity", "--file-selection", "--directory", "--title="+title)
	case "kdialog":
		home, _ := os.UserHomeDir()
		cmd = exec.Command("kdialog", "--title", title, "--getexistingdirectory", home)
	default:
		return "", errors.New("Install Zenity or KDialog to open the folder picker.")
	}
	raw, e := cmd.Output()
	if e != nil {
		var exit *exec.ExitError
		if errors.As(e, &exit) && exit.ExitCode() == 1 && len(raw) == 0 && !strings.Contains(strings.ToLower(string(exit.Stderr)), "cannot open display") {
			return "", nil
		}
		return "", errors.New("The system folder picker could not start. Check the desktop session.")
	}
	path := strings.TrimSuffix(string(raw), "\n")
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\n\r\x00") || !utf8.ValidString(path) {
		return "", errors.New("Choose a single local directory with a UTF-8 name.")
	}
	info, e := os.Stat(path)
	if e != nil || !info.IsDir() {
		return "", errors.New("The selected directory is unavailable.")
	}
	return filepath.Clean(path), nil
}
func openWindow(url string) error {
	if !graphical() {
		return errors.New("No graphical desktop session. Run watchkit --local-server for a private local link.")
	}
	cmd := exec.Command("xdg-open", url)
	if e := cmd.Start(); e != nil {
		return errors.New("Could not start the browser. Install xdg-utils or use watchkit --local-server.")
	}
	// Some desktop openers wait until the browser exits. Always reap the
	// launcher, without making the dashboard's lifetime depend on the browser.
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		if err != nil {
			return errors.New("Set a default browser or use watchkit --local-server.")
		}
		return nil
	case <-time.After(1500 * time.Millisecond):
		return nil
	}
}
func showError(msg string) {
	fmt.Fprintln(os.Stderr, "Watchkit:", msg)
	if !graphical() {
		return
	}
	switch selectDialog() {
	case "zenity":
		_ = exec.Command("zenity", "--error", "--title=Watchkit", "--no-markup", "--text="+msg).Run()
	case "kdialog":
		_ = exec.Command("kdialog", "--title", "Watchkit", "--error", msg).Run()
	}
}
func desktopFeatures() (bool, bool) {
	_, a := os.Stat("/proc/net/arp")
	_, b := os.Stat("/proc/net/tcp")
	return graphical() && selectDialog() != "", a == nil && b == nil
}

func linuxNeighbors(src io.Reader, iface string) (map[string]string, error) {
	scan := bufio.NewScanner(src)
	if !scan.Scan() || !strings.Contains(scan.Text(), "HW address") || !strings.Contains(scan.Text(), "Device") {
		return nil, errors.New("The Linux neighbor table is unavailable or incomplete.")
	}
	out := make(map[string]string)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) != 6 || f[5] != iface {
			continue
		}
		ip := net.ParseIP(f[0])
		flags, e := strconv.ParseUint(f[2], 0, 32)
		if e != nil || flags&2 == 0 || !validIP(ip) {
			continue
		}
		mac, e := net.ParseMAC(f[3])
		if e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		out[ip.String()] = mac.String()
	}
	return out, scan.Err()
}
func endpoint(raw string) (string, uint16, bool) {
	addr, port, ok := strings.Cut(raw, ":")
	if !ok || len(addr) != 8 || len(port) != 4 {
		return "", 0, false
	}
	host, e := strconv.ParseUint(addr, 16, 32)
	if e != nil {
		return "", 0, false
	}
	p, e := strconv.ParseUint(port, 16, 16)
	if e != nil {
		return "", 0, false
	}
	ip := make(net.IP, 4)
	binary.NativeEndian.PutUint32(ip, uint32(host))
	return ip.String(), uint16(p), true
}
func linuxConnections(src io.Reader, local string, table map[string]string) (map[string]bool, error) {
	scan := bufio.NewScanner(src)
	if !scan.Scan() || !strings.Contains(scan.Text(), "local_address") {
		return nil, errors.New("TCP metadata unavailable")
	}
	out := make(map[string]bool)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) < 4 || f[3] != "01" {
			continue
		}
		address, port, valid := endpoint(f[1])
		if !valid || address != local {
			continue
		}
		peer, p, valid := endpoint(f[2])
		if valid && table[peer] != "" && (port == 80 || p == 80) {
			out[peer] = true
		}
	}
	return out, scan.Err()
}
func platformTables(chosen adapter) (map[string]string, map[string]bool, []string, error) {
	arp, e := os.Open("/proc/net/arp")
	if e != nil {
		return nil, nil, nil, errors.New("Cannot open the Linux IPv4 neighbor cache. Check access to /proc/net/arp.")
	}
	table, e := linuxNeighbors(arp, chosen.Name)
	_ = arp.Close()
	if e != nil {
		return nil, nil, nil, e
	}
	warnings := []string{}
	web := map[string]bool{}
	if len(table) > 0 {
		tcp, err := os.Open("/proc/net/tcp")
		if err == nil {
			web, err = linuxConnections(tcp, chosen.IP, table)
			_ = tcp.Close()
		}
		if err != nil {
			web = nil
			warnings = append(warnings, "TCP metadata unavailable. Showing cached neighbors only.")
		}
	}
	return table, web, warnings, nil
}
