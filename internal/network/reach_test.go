package network

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"testing"
)

func TestReachRouting(t *testing.T) {
	const router = `device: R1
interface: lan 10.0.1.1/24
interface: link 10.0.2.1/24
`
	const neighbor = `device: R2
interface: link 10.0.2.2/24
interface: lan 10.0.3.1/24
`
	const connected = "interface: dst 10.0.3.2/24\n"
	const routeToNeighbor = "route: 10.0.3.0/24 via 10.0.2.2\n"
	const routeToLoop = "route: 10.0.3.0/24 via 10.0.2.1\n"

	tests := []struct {
		name    string
		configs []string
		status  Status
		path    []string
	}{
		{"connected route", []string{router + connected}, StatusAllowed, []string{"R1"}},
		{"connected route wins a tie", []string{router + connected + routeToNeighbor, neighbor}, StatusAllowed, []string{"R1"}},
		{"more specific static route wins", []string{router + connected + "route: 10.0.3.0/25 via 10.0.2.2\n", neighbor}, StatusAllowed, []string{"R1", "R2"}},
		{"more specific static route wins over default", []string{router + "route: 0.0.0.0/0 via 10.0.2.99\n" + routeToNeighbor, neighbor}, StatusAllowed, []string{"R1", "R2"}},
		{"default route", []string{router + "route: 0.0.0.0/0 via 10.0.2.2\n", neighbor}, StatusAllowed, []string{"R1", "R2"}},
		{"no route", []string{router, neighbor}, StatusUnreachable, []string{"R1"}},
		{"unknown next hop", []string{router + routeToNeighbor}, StatusUnreachable, []string{"R1"}},
		{"next hop outside directly connected networks", []string{router + "route: 10.0.3.0/24 via 10.0.3.1\n", neighbor}, StatusUnreachable, []string{"R1"}},
		{"next hop on the same device", []string{router + routeToLoop}, StatusUnreachable, []string{"R1"}},
		{"routing loop", []string{router + routeToNeighbor, "device: R2\ninterface: link 10.0.2.2/24\n" + routeToLoop}, StatusUnreachable, []string{"R1", "R2", "R1"}},
	}
	packet := Packet{Source: netip.MustParseAddr("10.0.1.10"), Destination: netip.MustParseAddr("10.0.3.20")}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			network := loadRoutingConfigs(t, test.configs...)
			result, err := network.Reach(packet)
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != test.status || !slices.Equal(result.Path, test.path) {
				t.Fatalf("Reach() = %+v, want %s %v", result, test.status, test.path)
			}
		})
	}
}

func TestReachIngress(t *testing.T) {
	const router = "device: R1\ninterface: lan 10.0.1.1/24\n"
	const other = "device: R2\ninterface: lan 10.0.1.2/24\n"
	const specific = "device: R3\ninterface: lan 10.0.1.3/25\ninterface: lan2 10.0.1.4/25\n"
	packet := Packet{Source: netip.MustParseAddr("10.0.1.10"), Destination: netip.MustParseAddr("10.0.1.20")}

	t.Run("unknown source network", func(t *testing.T) {
		network := loadRoutingConfigs(t, "device: R1\ninterface: lan 10.0.8.1/24\n")
		result, err := network.Reach(packet)
		if err != nil || result.Status != StatusUnreachable || len(result.Path) != 0 {
			t.Fatalf("Reach() = (%+v, %v), want UNREACHABLE with empty path", result, err)
		}
	})

	t.Run("equal prefixes on different devices", func(t *testing.T) {
		network := loadRoutingConfigs(t, router, other)
		if _, err := network.Reach(packet); !errors.Is(err, ErrAmbiguousIngress) {
			t.Fatalf("Reach() returned %v, want ErrAmbiguousIngress", err)
		}
	})

	t.Run("more specific device resolves the tie", func(t *testing.T) {
		network := loadRoutingConfigs(t, router, other, specific)
		result, err := network.Reach(packet)
		if err != nil || result.Status != StatusAllowed || !slices.Equal(result.Path, []string{"R3"}) {
			t.Fatalf("Reach() = (%+v, %v), want ALLOWED [R3]", result, err)
		}
	})
}

func loadRoutingConfigs(t *testing.T, configs ...string) *Network {
	t.Helper()
	dir := t.TempDir()
	for i, config := range configs {
		writeConfig(t, dir, strconv.Itoa(i)+".conf", config)
	}
	network, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return network
}
