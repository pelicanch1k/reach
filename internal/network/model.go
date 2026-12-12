package network

import "net/netip"

type Network struct {
	devices []Device
	// Each interface IP maps to the index of its device in devices.
	deviceByInterfaceIP map[netip.Addr]int
}

type Device struct {
	Name       string
	Interfaces []Interface
	Routes     []Route   // Static routes. Connected routes come from Interfaces.
	ACL        []ACLRule // Order matters. An empty slice allows traffic.
}

type Interface struct {
	Name    string
	Address netip.Addr   // Original interface IP, including host bits.
	Subnet  netip.Prefix // Connected subnet with host bits cleared.
}

type Route struct {
	Destination netip.Prefix
	NextHop     netip.Addr
}

type ACLRule struct {
	Action      string
	Protocol    string       // "ip" matches any modeled IPv4 protocol.
	Source      netip.Prefix // 0.0.0.0/0 represents "any".
	Destination netip.Prefix // 0.0.0.0/0 represents "any".
	Port        *uint16      // Destination port. Nil leaves the port unconstrained.
}

type Packet struct {
	Source      netip.Addr
	Destination netip.Addr
	Protocol    string
	Port        *uint16 // Destination port. Nil means the packet has no port.
}

type Status string

const (
	StatusAllowed     Status = "ALLOWED"
	StatusDenied      Status = "DENIED"
	StatusUnreachable Status = "UNREACHABLE"
)

type Result struct {
	Status Status
	Path   []string // Device names in visit order.
}
