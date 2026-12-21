package agentapi

import (
	"encoding/json"
	"testing"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// A worker may only report on the address it was given. Kept responses are
// held to that like every other web observation: a body "from" another
// company's server, filed under this task, would be evidence planted on the
// wrong service.
func TestConfineViolation(t *testing.T) {
	target, _ := json.Marshal(scanproto.Target{IP: "192.0.2.10", Port: 443, Host: "www.example.org"})
	ev := &scanproto.HTTPEvidence{Path: "/"}
	cases := []struct {
		name string
		obs  scanproto.Observation
		bad  bool
	}{
		{"evidence on the target", scanproto.Observation{Type: scanproto.ObsEvidence, IP: "192.0.2.10", Evidence: ev}, false},
		{"evidence elsewhere", scanproto.Observation{Type: scanproto.ObsEvidence, IP: "198.51.100.7", Evidence: ev}, true},
		{"http elsewhere", scanproto.Observation{Type: scanproto.ObsHTTP, IP: "198.51.100.7"}, true},
		{"tech on the target", scanproto.Observation{Type: scanproto.ObsTech, IP: "192.0.2.10"}, false},
		// A name a stage discovers is not an address it touched.
		{"subdomain", scanproto.Observation{Type: scanproto.ObsSubdomain, Domain: "x.example.org"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bad, why := confineViolation(target, []scanproto.Observation{c.obs})
			if bad != c.bad {
				t.Fatalf("violation=%v (%s), want %v", bad, why, c.bad)
			}
		})
	}
	// One bad observation condemns the batch, wherever it sits.
	batch := []scanproto.Observation{
		{Type: scanproto.ObsEvidence, IP: "192.0.2.10", Evidence: ev},
		{Type: scanproto.ObsEvidence, IP: "198.51.100.7", Evidence: ev},
	}
	if bad, _ := confineViolation(target, batch); !bad {
		t.Error("a batch with one stray observation passed")
	}
	// Discovery stages have no address to confine to.
	domainTask, _ := json.Marshal(scanproto.Target{Domain: "example.org"})
	if bad, _ := confineViolation(domainTask, batch); bad {
		t.Error("a domain task was confined by address")
	}
}
