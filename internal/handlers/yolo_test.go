package handlers

import "testing"

func TestMayCopyWith(t *testing.T) {
	y := &yoloFiles{tpcHosts: []string{"eos.example.org", "*.EXAMPLE.net", "192.0.2.1"}}
	for host, want := range map[string]bool{
		"eos.example.org": true, "EOS.example.org": true, "eos.example.org.": true, "192.0.2.1": true,
		"eos.example.net": true, "a.b.example.net": true,
		"example.org": false, "x.eos.example.org": false, "eos.example.org.evil.net": false, "192.0.2.10": false,
		"example.net": false, ".example.net": false, "evilexample.net": false, "example.net.evil.net": false, "": false,
	} {
		if got := y.mayCopyWith(host); got != want {
			t.Errorf("%q: %t", host, got)
		}
	}
	if (&yoloFiles{}).mayCopyWith("eos.example.org") {
		t.Error("no hosts are any host")
	}
}
