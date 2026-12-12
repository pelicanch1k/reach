package network

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrAmbiguousIngress means multiple devices match the source equally well.
var ErrAmbiguousIngress = errors.New("ambiguous ingress device")

// Reach follows the IPv4 forwarding path and evaluates each device's ACL.
func (network *Network) Reach(packet Packet) (Result, error) {
	if !packet.Source.Is4() || !packet.Destination.Is4() {
		return Result{}, errors.New("packet source and destination must be IPv4 addresses")
	}
	current, err := network.ingressDevice(packet.Source)
	if err != nil {
		return Result{}, err
	}
	result := Result{Status: StatusUnreachable}
	if current == -1 {
		return result, nil
	}

	visited := make(map[int]bool)
	for {
		device := &network.devices[current]
		result.Path = append(result.Path, device.Name)
		if visited[current] {
			return result, nil
		}
		visited[current] = true

		if !device.allows(packet) {
			result.Status = StatusDenied
			return result, nil
		}
		route, found := device.bestRoute(packet.Destination)
		if !found {
			return result, nil
		}
		if !route.NextHop.IsValid() {
			result.Status = StatusAllowed
			return result, nil
		}
		next, reachable := network.nextDevice(current, route.NextHop)
		if !reachable {
			return result, nil
		}
		current = next
	}
}

func (network *Network) ingressDevice(source netip.Addr) (int, error) {
	bestIndex, bestBits := -1, -1
	ambiguous := false
	for index := range network.devices {
		for _, iface := range network.devices[index].Interfaces {
			if !iface.Subnet.Contains(source) {
				continue
			}
			bits := iface.Subnet.Bits()
			if bits > bestBits {
				bestIndex, bestBits = index, bits
				ambiguous = false
			} else if bits == bestBits && bestIndex != index {
				ambiguous = true
			}
		}
	}
	if ambiguous {
		return -1, fmt.Errorf("%w for source %s (/%d)", ErrAmbiguousIngress, source, bestBits)
	}
	return bestIndex, nil
}

// bestRoute represents a connected route with an unset NextHop.
func (device *Device) bestRoute(destination netip.Addr) (Route, bool) {
	var best Route
	for _, iface := range device.Interfaces {
		if iface.Subnet.Bits() > best.Destination.Bits() && iface.Subnet.Contains(destination) {
			best = Route{Destination: iface.Subnet}
		}
	}
	// Strict comparison keeps a connected route when prefix lengths are equal.
	for _, route := range device.Routes {
		if route.Destination.Bits() > best.Destination.Bits() && route.Destination.Contains(destination) {
			best = route
		}
	}
	return best, best.Destination.IsValid()
}

func (network *Network) nextDevice(current int, nextHop netip.Addr) (int, bool) {
	next, found := network.deviceByInterfaceIP[nextHop]
	if !found || next == current {
		return 0, false
	}
	for _, iface := range network.devices[current].Interfaces {
		if iface.Subnet.Contains(nextHop) {
			return next, true
		}
	}
	return 0, false
}
