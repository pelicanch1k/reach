package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	config := `device: R1
interface: lan 10.0.1.1/24
acl: deny tcp any -> any port 22
acl: allow ip any -> any
`
	if err := os.WriteFile(filepath.Join(dir, "r1.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"denied with path", []string{"--src", "10.0.1.10", "--dst", "10.0.1.20", "--proto", "tcp", "--port", "22"}, 0, "DENIED\nPath: R1\n", ""},
		{"allowed with path", []string{"--src", "10.0.1.10", "--dst", "10.0.1.20", "--proto", "icmp"}, 0, "ALLOWED\nPath: R1\n", ""},
		{"no ingress", []string{"--src", "10.0.8.10", "--dst", "10.0.1.20", "--proto", "icmp"}, 0, "UNREACHABLE\nPath: (none)\n", ""},
		{"IPv6 rejected", []string{"--src", "::1"}, 2, "", "--src must be an IPv4 address"},
		{"port overflow", []string{"--port", "65536"}, 2, "", "expected a decimal port"},
		{"ICMP port rejected", []string{"--src", "10.0.1.10", "--dst", "10.0.1.20", "--proto", "icmp", "--port", "22"}, 2, "", "--port is only valid for tcp or udp"},
		{"invalid configuration directory", []string{"--src", "10.0.1.10", "--dst", "10.0.1.20", "--proto", "icmp", "--config-dir", filepath.Join(dir, "missing")}, 1, "", "load configurations"},
		{"help", []string{"--help"}, 0, "", "Usage of reach:"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"--config-dir", dir}, test.args...)
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != test.code {
				t.Fatalf("exit code = %d, want %d, stderr = %q", code, test.code, stderr.String())
			}
			if stdout.String() != test.stdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), test.stdout)
			}
			if test.stderr == "" && stderr.Len() != 0 || !strings.Contains(stderr.String(), test.stderr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), test.stderr)
			}
		})
	}
}
