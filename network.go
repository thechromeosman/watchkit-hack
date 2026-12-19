package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type adapter struct {
	Name  string `json:"name"`
	IP    string `json:"ip"`
	Index int    `json:"-"`
	ID    string `json:"id"`
}
type device struct {
	IP    string   `json:"ip"`
	MAC   string   `json:"mac"`
	Hints []string `json:"hints"`
	Web   bool     `json:"possible_http"`
}
type hint struct{ ip, mac, label string }
type monitor struct {
	conn      *net.UDPConn
	source    string
	hints     map[hint]time.Time
	refreshed time.Time
}

func validIP(ip net.IP) bool { return ip.To4() != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) }
func adapters() ([]adapter, error) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		return nil, errors.New("Live observation requires Linux or Windows.")
	}
	list, e := net.Interfaces()
	if e != nil {
		return nil, errors.New("Cannot list network adapters. Check that Watchkit has access to the network settings on this computer.")
	}
	result := []adapter{}
	unreadable := false
	for _, iface := range list {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			unreadable = true
			continue
		}
		for _, addr := range addresses {
			if a, ok := addr.(*net.IPNet); ok && validIP(a.IP) {
				result = append(result, adapter{Name: iface.Name, IP: a.IP.String(), Index: iface.Index, ID: strconv.Itoa(iface.Index) + "@" + a.IP.String()})
			}
		}
	}
	if len(result) == 0 && unreadable {
		return nil, errors.New("Cannot read adapter addresses. Check your network connection and local access settings.")
	}
	return result, nil
}

// Windows returns fixed-width DWORD records with a 4-byte count. IP addresses
// and the low 16 bits of TCP port fields are in network byte order.
func tableRows(raw []byte, stride int) ([]byte, error) {
	if len(raw) < 4 || stride <= 0 {
		return nil, errors.New("incomplete Windows table header")
	}
	count := int(binary.LittleEndian.Uint32(raw))
	if count < 0 || count > (len(raw)-4)/stride {
		return nil, errors.New("incomplete Windows table")
	}
	return raw[4 : 4+stride*count], nil
}
func parseNeighbors(raw []byte, adapterIndex int) (map[string]string, error) {
	const stride = 24
	rows, e := tableRows(raw, stride)
	if e != nil {
		return nil, e
	}
	table := make(map[string]string)
	for len(rows) > 0 {
		row := rows[:stride]
		rows = rows[stride:]
		index := binary.LittleEndian.Uint32(row)
		size := binary.LittleEndian.Uint32(row[4:])
		kind := binary.LittleEndian.Uint32(row[20:])
		if int(index) != adapterIndex || size != 6 || (kind != 3 && kind != 4) {
			continue
		}
		ip := net.IP(row[16:20])
		mac := net.HardwareAddr(row[8:14])
		if !validIP(ip) || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		table[ip.String()] = mac.String()
	}
	return table, nil
}
func parseConnections(raw []byte, local string, table map[string]string) (map[string]bool, error) {
	const stride = 20
	rows, e := tableRows(raw, stride)
	if e != nil {
		return nil, e
	}
	peers := make(map[string]bool)
	for len(rows) > 0 {
		row := rows[:stride]
		rows = rows[stride:]
		if binary.LittleEndian.Uint32(row) != 5 || net.IP(row[4:8]).String() != local {
			continue
		}
		remote := net.IP(row[12:16]).String()
		if table[remote] != "" && (binary.BigEndian.Uint16(row[8:10]) == 80 || binary.BigEndian.Uint16(row[16:18]) == 80) {
			peers[remote] = true
		}
	}
	return peers, nil
}

var classes = map[string]string{"_ipp": "Printer", "_ipps": "Printer", "_printer": "Printer", "_airplay": "Media receiver", "_raop": "Speaker", "_googlecast": "Cast receiver", "_hap": "Smart home", "_matter": "Smart home", "_smb": "File sharing", "_scanner": "Scanner", "_daap": "Media library", "_workstation": "Computer"}

// Only keep a fixed set of broad service categories for an address already in the selected cache.
func labels(b []byte, at int) ([]string, int) {
	result := []string{}
	resume, total := 0, 0
	for step := 0; step < 128 && at < len(b); step++ {
		n := int(b[at])
		at++
		if n == 0 {
			if resume > 0 {
				at = resume
			}
			return result, at
		}
		if n&192 == 192 {
			if at >= len(b) {
				break
			}
			if resume == 0 {
				resume = at + 1
			}
			at = (n&63)<<8 | int(b[at])
			continue
		}
		total += n + 1
		if n > 63 || at+n > len(b) || total > 254 {
			break
		}
		result = append(result, strings.ToLower(string(b[at:at+n])))
		at += n
	}
	return nil, -1
}
func serviceHints(b []byte) map[string]uint32 {
	u := func(i int) int { return int(binary.BigEndian.Uint16(b[i:])) }
	if len(b) < 12 || len(b) > 9000 || u(2)&0xfa0f != 0x8000 {
		return nil
	}
	q, n := u(4), u(6)+u(8)+u(10)
	if n+q > 256 {
		return nil
	}
	pos := 12
	out := map[string]uint32{}
	for i := 0; i < q+n; i++ {
		name, next := labels(b, pos)
		if next < 0 || next+4 > len(b) {
			return nil
		}
		if i < q {
			pos = next + 4
			continue
		}
		if next+10 > len(b) {
			return nil
		}
		pos = next + 10 + u(next+8)
		if pos > len(b) {
			return nil
		}
		if len(name) < 3 || (u(next) != 12 && u(next) != 33) || u(next+2)&32767 != 1 {
			continue
		}
		last := name[len(name)-3:]
		label := classes[last[0]]
		if label != "" && (last[1] == "_tcp" || last[1] == "_udp") && last[2] == "local" {
			out[label] = min(uint32(300), binary.BigEndian.Uint32(b[next+4:]))
		}
	}
	return out
}
func (m *monitor) close() {
	if m.conn != nil {
		m.conn.Close()
	}
	*m = monitor{}
}
func (m *monitor) update(a adapter, table map[string]string) error {
	if m.conn == nil {
		iface, e := net.InterfaceByIndex(a.Index)
		if e != nil {
			return e
		}
		c, e := net.ListenMulticastUDP("udp4", iface, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
		if e != nil {
			return e
		}
		m.conn = c
		m.source = a.ID
		m.hints = map[hint]time.Time{}
	}
	var buf [9001]byte
	if e := m.conn.SetReadDeadline(time.Now().Add(130 * time.Millisecond)); e != nil {
		return e
	}
	for i := 0; i < 128; i++ {
		n, from, e := m.conn.ReadFromUDP(buf[:])
		if e != nil {
			if err, ok := e.(net.Error); ok && err.Timeout() {
				break
			}
			return e
		}
		ip := from.IP.String()
		mac := table[ip]
		if from.Port != 5353 || mac == "" {
			continue
		}
		for label, ttl := range serviceHints(buf[:n]) {
			m.hints[hint{ip, mac, label}] = time.Now().Add(time.Second * time.Duration(ttl))
		}
	}
	for key, expiry := range m.hints {
		if !time.Now().Before(expiry) || table[key.ip] != key.mac {
			delete(m.hints, key)
		}
	}
	return nil
}
func (m *monitor) read(ctx context.Context, id string, mdns bool) (any, error) {
	choices, e := adapters()
	if e != nil {
		return nil, e
	}
	var chosen adapter
	for _, a := range choices {
		if a.ID == id {
			chosen = a
		}
	}
	if chosen.IP == "" {
		m.close()
		return nil, errors.New("Select an active private IPv4 adapter.")
	}
	if m.source != id || !mdns {
		m.close()
	}
	m.refreshed = time.Now()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	table, web, warnings, e := platformTables(chosen)
	if e != nil {
		return nil, e
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if mdns {
		if e = m.update(chosen, table); e != nil {
			m.close()
			warnings = append(warnings, "mDNS listener unavailable. Cache-only view.")
		}
	}
	list := []device{}
	for ip, mac := range table {
		item := device{ip, mac, []string{}, web[ip]}
		for k := range m.hints {
			if k.ip == ip && k.mac == mac {
				item.Hints = append(item.Hints, k.label)
			}
		}
		sort.Strings(item.Hints)
		list = append(list, item)
	}
	sort.Slice(list, func(i, j int) bool {
		return binary.BigEndian.Uint32(net.ParseIP(list[i].IP).To4()) < binary.BigEndian.Uint32(net.ParseIP(list[j].IP).To4())
	})
	return object{"devices": list, "warnings": warnings, "mdns": m.conn != nil}, nil
}
