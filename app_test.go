package main

import (
	"bytes"
	"encoding/binary"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSession(t *testing.T) {
	a := &application{host: "127.0.0.1:12345", key: nonce(), monitor: &monitor{}}
	for _, test := range []struct {
		host, origin, key, body string
		want                    int
	}{
		{a.host, "http://" + a.host, a.key, `{"action":"ping"}`, 200},
		{a.host, "http://" + a.host, "", `{"action":"ping"}`, 403},
		{a.host, "http://example.org", a.key, `{"action":"ping"}`, 403},
		{"example.org", "http://" + a.host, a.key, `{"action":"ping"}`, 403},
		{a.host, "http://" + a.host, a.key, `{"action":"check","path":"/tmp"}`, 400},
		{a.host, "http://" + a.host, a.key, `{"action":"ping"}{}`, 400},
	} {
		req := httptest.NewRequest("POST", "http://"+test.host+"/action", strings.NewReader(test.body))
		req.Header.Set("X-Watchkit", test.key)
		req.Header.Set("Origin", test.origin)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != test.want {
			t.Fatalf("%d want %d", w.Code, test.want)
		}
	}
	rt := httptest.NewRequest("GET", "http://"+a.host+"/", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, rt)
	if !bytes.Contains(w.Body.Bytes(), []byte("ExtRay")) || bytes.Contains(w.Body.Bytes(), []byte(a.key)) {
		t.Fatal("page or key leak")
	}
}
func TestFolderSelectionBound(t *testing.T) {
	a := &application{folder: "example", selection: "selection", monitor: &monitor{}}
	for _, action := range []string{"check", "install", "uninstall", "unknown"} {
		if _, e := a.act(httptest.NewRequest("GET", "/", nil).Context(), request{Action: action, Selection: "wrong"}); e == nil {
			t.Errorf("%s allowed", action)
		}
	}
}
func TestWindowsNeighborTable(t *testing.T) {
	raw := make([]byte, 4+24*5)
	le := binary.LittleEndian
	le.PutUint32(raw, 5)
	for i := 0; i < 5; i++ {
		row := raw[4+i*24:]
		le.PutUint32(row, 7)
		le.PutUint32(row[4:], 6)
		copy(row[8:], []byte{2, 0, 0, 0, 255, 255})
		copy(row[16:], []byte{192, 168, 0, byte(7 + i)})
		le.PutUint32(row[20:], 3)
		switch i {
		case 1:
			row[19] = 7
			le.PutUint32(row, 8)
		case 2:
			le.PutUint32(row[20:], 2)
		case 3:
			row[8] = 1
		case 4:
			le.PutUint32(row[4:], 8)
		}
	}
	peers, e := parseNeighbors(raw, 7)
	if e != nil || len(peers) != 1 || peers["192.168.0.7"] != "02:00:00:00:ff:ff" {
		t.Fatal(peers, e)
	}
	if _, e = parseNeighbors(raw[:len(raw)-1], 7); e == nil {
		t.Fatal("truncated table accepted")
	}
	if empty, e := parseNeighbors(make([]byte, 4), 7); e != nil || len(empty) > 0 {
		t.Fatal("empty table failed")
	}
}
func TestWindowsTCPTable(t *testing.T) {
	raw := make([]byte, 24)
	table := map[string]string{"192.168.4.7": "02:00:00:00:00:07"}
	raw[0] = 1
	raw[4] = 5
	copy(raw[8:], []byte{192, 168, 4, 9})
	copy(raw[16:], []byte{192, 168, 4, 7})
	raw[21] = 80
	test := func(local string, want bool) {
		t.Helper()
		web, e := parseConnections(raw, local, table)
		if e != nil || web["192.168.4.7"] != want {
			t.Fatal(web, e)
		}
	}
	test("192.168.4.9", true)
	test("192.168.4.8", false)
	raw[21] = 0
	test("192.168.4.9", false)
	raw[13] = 80
	test("192.168.4.9", true)
	raw[4] = 3
	test("192.168.4.9", false)
	if _, e := parseConnections(raw[:5], "192.168.4.9", table); e == nil {
		t.Fatal("truncated TCP row accepted")
	}
}
func FuzzLocalTables(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		table, _ := parseNeighbors(data, 5)
		_, _ = parseConnections(data, "10.0.0.1", table)
	})
}
func TestServiceHint(t *testing.T) {
	buf := new(bytes.Buffer)
	for _, k := range []uint16{0, 0x8400, 1, 1, 0, 0} {
		binary.Write(buf, binary.BigEndian, k)
	}
	buf.WriteString("\x04_ipp\x04_tcp\x05local\x00\x00\x0c\x00\x01")
	buf.WriteString("\xc0\x0c\x00\x0c\x00\x01\x00\x00\x02\x58\x00\x02\xc0\x0c")
	b := buf.Bytes()
	if v := serviceHints(b); len(v) != 1 || v["Printer"] != 300 {
		t.Fatal(v)
	}
	for i := range b {
		if len(serviceHints(b[:i])) > 0 {
			t.Fatal("truncated input accepted")
		}
	}
	b[12] = 0xc0
	b[13] = 12
	if serviceHints(b) != nil {
		t.Fatal("compression loop")
	}
}
func FuzzServiceHints(f *testing.F) {
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, raw []byte) { serviceHints(raw) })
}
