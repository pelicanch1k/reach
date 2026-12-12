package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"reach/internal/network"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reach", flag.ContinueOnError)
	flags.SetOutput(stderr)

	configDir := flags.String("config-dir", "./configs", "directory containing device configurations")
	source := flags.String("src", "", "source IPv4 address (required)")

	destination := flags.String("dst", "", "destination IPv4 address (required)")
	protocol := flags.String("proto", "", "packet protocol: tcp, udp, or icmp (required)")
	var port *uint16
	flags.Func("port", "destination port for tcp or udp (0–65535)", func(value string) error {
		number, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return errors.New("expected a decimal port in 0–65535")
		}
		parsed := uint16(number)
		port = &parsed
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "reach: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	src, err := parseAddress("src", *source)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	dst, err := parseAddress("dst", *destination)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	switch *protocol {
	case "tcp", "udp", "icmp":
	default:
		fmt.Fprintln(stderr, "reach: --proto must be tcp, udp, or icmp")
		return 2
	}
	if port != nil && *protocol == "icmp" {
		fmt.Fprintln(stderr, "reach: --port is only valid for tcp or udp")
		return 2
	}

	model, err := network.Load(*configDir)
	if err != nil {
		fmt.Fprintf(stderr, "reach: load configurations: %v\n", err)
		return 1
	}
	result, err := model.Reach(network.Packet{Source: src, Destination: dst, Protocol: *protocol, Port: port})
	if err != nil {
		fmt.Fprintf(stderr, "reach: %v\n", err)
		return 1
	}
	path := strings.Join(result.Path, " -> ")
	if len(result.Path) == 0 {
		path = "(none)"
	}
	fmt.Fprintf(stdout, "%s\nPath: %s\n", result.Status, path)
	return 0
}

func parseAddress(name, value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() {
		return netip.Addr{}, fmt.Errorf("reach: --%s must be an IPv4 address, got %q", name, value)
	}
	return address, nil
}
