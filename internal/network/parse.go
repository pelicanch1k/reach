package network

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Load reads one device from each regular file in configDir.
func Load(configDir string) (*Network, error) {
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return nil, err
	}

	network := &Network{deviceByInterfaceIP: make(map[netip.Addr]int)}
	deviceFiles := make(map[string]string)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(configDir, entry.Name())
		device, err := parseDevice(path)
		if err != nil {
			return nil, err
		}
		if previousFile, exists := deviceFiles[device.Name]; exists {
			return nil, fmt.Errorf("%s: device %q is already defined in %s", path, device.Name, previousFile)
		}
		for _, iface := range device.Interfaces {
			if index, exists := network.deviceByInterfaceIP[iface.Address]; exists {
				return nil, fmt.Errorf("%s: interface IP %s is already defined on device %q", path, iface.Address, network.devices[index].Name)
			}
			network.deviceByInterfaceIP[iface.Address] = len(network.devices)
		}
		network.devices = append(network.devices, device)
		deviceFiles[device.Name] = path
	}
	if len(network.devices) == 0 {
		return nil, fmt.Errorf("%s: no device configuration files", configDir)
	}
	return network, nil
}

func parseDevice(path string) (Device, error) {
	file, err := os.Open(path)
	if err != nil {
		return Device{}, err
	}
	defer file.Close()

	var device Device
	scanner := bufio.NewScanner(file)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := parseDeviceLine(&device, line); err != nil {
			return Device{}, fmt.Errorf("%s:%d: %w", path, lineNumber, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return Device{}, fmt.Errorf("%s:%d: %w", path, lineNumber+1, err)
	}
	if device.Name == "" {
		return Device{}, fmt.Errorf("%s: missing device declaration", path)
	}
	return device, nil
}

func parseDeviceLine(device *Device, line string) error {
	key, value, found := strings.Cut(line, ":")
	if !found {
		return fmt.Errorf("expected key: value")
	}
	fields := strings.Fields(value)
	switch strings.TrimSpace(key) {
	case "device":
		if len(fields) != 1 {
			return fmt.Errorf("expected device: <name>")
		}
		if device.Name != "" {
			return fmt.Errorf("duplicate device declaration")
		}
		device.Name = fields[0]
	case "interface":
		iface, err := parseInterface(fields)
		if err != nil {
			return err
		}
		for _, previous := range device.Interfaces {
			if previous.Name == iface.Name {
				return fmt.Errorf("duplicate interface name %q", iface.Name)
			}
			if previous.Address == iface.Address {
				return fmt.Errorf("duplicate interface IP %s", iface.Address)
			}
		}
		device.Interfaces = append(device.Interfaces, iface)
	case "route":
		route, err := parseRoute(fields)
		if err != nil {
			return err
		}
		for _, previous := range device.Routes {
			if previous.Destination == route.Destination {
				if previous.NextHop == route.NextHop {
					return nil
				}
				return fmt.Errorf("conflicting static routes for %s", route.Destination)
			}
		}
		device.Routes = append(device.Routes, route)
	case "acl":
		rule, err := parseACLRule(fields)
		if err != nil {
			return err
		}
		device.ACL = append(device.ACL, rule)
	default:
		return fmt.Errorf("unknown configuration key %q", key)
	}
	return nil
}

func parseInterface(fields []string) (Interface, error) {
	if len(fields) != 2 {
		return Interface{}, fmt.Errorf("expected interface: <name> <IPv4/prefix>")
	}
	prefix, err := parseIPv4Prefix(fields[1])
	if err != nil {
		return Interface{}, err
	}
	return Interface{Name: fields[0], Address: prefix.Addr(), Subnet: prefix.Masked()}, nil
}

func parseRoute(fields []string) (Route, error) {
	if len(fields) != 3 || fields[1] != "via" {
		return Route{}, fmt.Errorf("expected route: <IPv4/prefix> via <IPv4>")
	}
	destination, err := parseIPv4Prefix(fields[0])
	if err != nil {
		return Route{}, err
	}
	nextHop, err := netip.ParseAddr(fields[2])
	if err != nil || !nextHop.Is4() {
		return Route{}, fmt.Errorf("invalid IPv4 next hop %q", fields[2])
	}
	return Route{Destination: destination.Masked(), NextHop: nextHop}, nil
}

func parseACLRule(fields []string) (ACLRule, error) {
	if (len(fields) != 5 && len(fields) != 7) || fields[3] != "->" {
		return ACLRule{}, fmt.Errorf("expected acl: <allow|deny> <protocol> <source> -> <destination> [port <number>]")
	}
	action, protocol := fields[0], fields[1]
	if action != "allow" && action != "deny" {
		return ACLRule{}, fmt.Errorf("invalid ACL action %q", action)
	}
	switch protocol {
	case "ip", "tcp", "udp", "icmp":
	default:
		return ACLRule{}, fmt.Errorf("invalid ACL protocol %q", protocol)
	}

	source, err := parseACLPrefix(fields[2])
	if err != nil {
		return ACLRule{}, fmt.Errorf("ACL source: %w", err)
	}
	destination, err := parseACLPrefix(fields[4])
	if err != nil {
		return ACLRule{}, fmt.Errorf("ACL destination: %w", err)
	}
	rule := ACLRule{Action: action, Protocol: protocol, Source: source, Destination: destination}
	if len(fields) == 7 {
		if fields[5] != "port" || (protocol != "tcp" && protocol != "udp") {
			return ACLRule{}, fmt.Errorf("optional port must use port <number> with tcp or udp")
		}
		number, err := strconv.ParseUint(fields[6], 10, 16)
		if err != nil {
			return ACLRule{}, fmt.Errorf("invalid ACL port %q, expected 0–65535", fields[6])
		}
		port := uint16(number)
		rule.Port = &port
	}
	return rule, nil
}

func parseACLPrefix(value string) (netip.Prefix, error) {
	if value == "any" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	prefix, err := parseIPv4Prefix(value)
	return prefix.Masked(), err
}

func parseIPv4Prefix(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("invalid IPv4 prefix %q", value)
	}
	return prefix, nil
}
