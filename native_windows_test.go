package main

import "testing"

// Windows CI exercises the same read-only OS calls as the dashboard. Identifiers
// remain in memory and neither a live observation loop nor mDNS is started.
func TestNativeServices(t *testing.T) {
	p, n := desktopFeatures()
	if !p || !n {
		t.Fatal("required Windows procedures missing")
	}
	for _, spec := range []struct {
		name   string
		stride int
	}{{"GetIpNetTable", 24}, {"GetTcpTable", 20}} {
		b, e := systemTable(spec.name)
		if e != nil {
			t.Fatal(spec.name, e)
		}
		if _, e := tableRows(b, spec.stride); e != nil {
			t.Fatal(spec.name, e)
		}
	}
	if _, e := adapters(); e != nil {
		t.Fatal(e)
	}
}
