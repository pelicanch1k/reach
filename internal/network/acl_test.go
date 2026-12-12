package network

import (
	"net/netip"
	"slices"
	"testing"
)

func TestReachACL(t *testing.T) {
	const router = "device: R1\ninterface: lan 10.0.1.1/24\ninterface: link 10.0.2.1/24\nroute: 10.0.3.0/24 via 10.0.2.2\n"
	const firewall = "device: FW1\ninterface: link 10.0.2.2/24\ninterface: lan 10.0.3.1/24\n"
	const denySSH = "acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22\n"
	const allowAll = "acl: allow ip any -> any\n"
	ssh, https := uint16(22), uint16(443)
	tests := []struct {
		name        string
		routerACL   string
		firewallACL string
		protocol    string
		port        *uint16
		wantStatus  Status
		wantPath    []string
	}{
		{"no ACL", "", "", "tcp", &ssh, StatusAllowed, []string{"R1", "FW1"}},
		{"deny on last device wins", "", denySSH + allowAll, "tcp", &ssh, StatusDenied, []string{"R1", "FW1"}},
		{"earlier allow wins", "", allowAll + denySSH, "tcp", &ssh, StatusAllowed, []string{"R1", "FW1"}},
		{"wrong port reaches fallback", "", denySSH + allowAll, "tcp", &https, StatusAllowed, []string{"R1", "FW1"}},
		{"absent port reaches fallback", "", denySSH + allowAll, "tcp", nil, StatusAllowed, []string{"R1", "FW1"}},
		{"different protocol reaches fallback", "", denySSH + allowAll, "udp", &ssh, StatusAllowed, []string{"R1", "FW1"}},
		{"rule without port matches ICMP", "", "acl: allow icmp any -> any\n", "icmp", nil, StatusAllowed, []string{"R1", "FW1"}},
		{"implicit deny for wrong source", "", "acl: allow tcp 10.0.8.0/24 -> any\n", "tcp", &ssh, StatusDenied, []string{"R1", "FW1"}},
		{"implicit deny for wrong destination", "", "acl: allow tcp any -> 10.0.8.0/24\n", "tcp", &ssh, StatusDenied, []string{"R1", "FW1"}},
		{"deny on ingress stops the path", denySSH, allowAll, "tcp", &ssh, StatusDenied, []string{"R1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			network := loadRoutingConfigs(t, router+test.routerACL, firewall+test.firewallACL)
			result, err := network.Reach(Packet{
				Source:      netip.MustParseAddr("10.0.1.10"),
				Destination: netip.MustParseAddr("10.0.3.20"),
				Protocol:    test.protocol,
				Port:        test.port,
			})
			if err != nil || result.Status != test.wantStatus || !slices.Equal(result.Path, test.wantPath) {
				t.Fatalf("Reach() = (%+v, %v), want %s %v", result, err, test.wantStatus, test.wantPath)
			}
		})
	}
}
