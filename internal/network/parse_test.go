package network

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "r1.conf", `# First router
device: R1
interface: eth0 10.0.1.1/24
interface: eth1 10.0.2.1/24
route: 10.0.3.20/24 via 10.0.2.2
route: 0.0.0.0/0 via 10.0.2.2
`)
	writeConfig(t, dir, "fw1.conf", `device: FW1
interface: eth0 10.0.2.2/24
interface: eth1 10.0.3.1/24
acl: deny tcp 10.0.1.10/24 -> 10.0.3.0/24 port 22
acl: allow ip any -> any
`)

	network, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(network.devices) != 2 {
		t.Fatalf("got %d devices, want 2", len(network.devices))
	}
	routerIndex, ok := network.deviceByInterfaceIP[netip.MustParseAddr("10.0.1.1")]
	if !ok || network.devices[routerIndex].Name != "R1" {
		t.Fatal("interface IP 10.0.1.1 should refer to R1")
	}
	router := network.devices[routerIndex]
	wantInterface := Interface{
		Name:    "eth0",
		Address: netip.MustParseAddr("10.0.1.1"),
		Subnet:  netip.MustParsePrefix("10.0.1.0/24"),
	}
	if len(router.Interfaces) != 2 || router.Interfaces[0] != wantInterface {
		t.Fatalf("R1 interfaces = %+v, want first interface %+v", router.Interfaces, wantInterface)
	}
	wantRoute := Route{
		Destination: netip.MustParsePrefix("10.0.3.0/24"),
		NextHop:     netip.MustParseAddr("10.0.2.2"),
	}
	if len(router.Routes) != 2 || router.Routes[0] != wantRoute {
		t.Fatalf("R1 routes = %+v, want first route %+v", router.Routes, wantRoute)
	}
	firewallIndex, ok := network.deviceByInterfaceIP[wantRoute.NextHop]
	if !ok || network.devices[firewallIndex].Name != "FW1" {
		t.Fatal("next hop 10.0.2.2 should refer to FW1")
	}
	acl := network.devices[firewallIndex].ACL
	if len(acl) != 2 {
		t.Fatalf("FW1 has %d ACL rules, want 2", len(acl))
	}
	first := acl[0]
	if first.Action != "deny" || first.Protocol != "tcp" || first.Port == nil || *first.Port != 22 ||
		first.Source != netip.MustParsePrefix("10.0.1.0/24") || first.Destination != wantRoute.Destination {
		t.Fatalf("unexpected first ACL rule: %+v", first)
	}
	anyIPv4 := netip.MustParsePrefix("0.0.0.0/0")
	if want := (ACLRule{Action: "allow", Protocol: "ip", Source: anyIPv4, Destination: anyIPv4}); acl[1] != want {
		t.Fatalf("second ACL rule = %+v, want %+v", acl[1], want)
	}
}

func TestLoadInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"missing device", "interface: eth0 10.0.1.1/24\n", "r1.conf: missing device declaration"},
		{"IPv6 interface", "device: R1\ninterface: eth0 2001:db8::1/64\n", "r1.conf:2: invalid IPv4 prefix"},
		{"duplicate interface IP", "device: R1\ninterface: eth0 10.0.1.1/24\ninterface: eth1 10.0.1.1/25\n", "r1.conf:3: duplicate interface IP"},
		{"conflicting routes", "device: R1\nroute: 10.0.3.0/24 via 10.0.2.2\nroute: 10.0.3.9/24 via 10.0.2.3\n", "r1.conf:3: conflicting static routes"},
		{"port overflow", "device: R1\nacl: allow tcp any -> any port 65536\n", "r1.conf:2: invalid ACL port"},
		{"ICMP port", "device: R1\nacl: allow icmp any -> any port 22\n", "r1.conf:2: optional port"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "r1.conf", test.config)
			if network, err := Load(dir); network != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load() returned (%v, %v), want nil and an error containing %q", network, err, test.want)
			}
		})
	}
}

func TestLoadDuplicateInterfaceIPAcrossDevices(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "r1.conf", "device: R1\ninterface: eth0 10.0.1.1/24\n")
	writeConfig(t, dir, "r2.conf", "device: R2\ninterface: eth0 10.0.1.1/25\n")

	if network, err := Load(dir); network != nil || err == nil || !strings.Contains(err.Error(), `10.0.1.1 is already defined on device "R1"`) {
		t.Fatalf("Load() returned (%v, %v), want nil and a duplicate address error", network, err)
	}
}

func writeConfig(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
