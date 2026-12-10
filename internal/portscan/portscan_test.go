package portscan

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("")
	if err != nil {
		t.Fatalf("ParsePorts empty: %v", err)
	}
	if !reflect.DeepEqual(got, DefaultPQCPorts) {
		t.Errorf("ParsePorts empty = %v, want %v", got, DefaultPQCPorts)
	}

	got, err = ParsePorts("8443, 443, 22, 443")
	if err != nil {
		t.Fatalf("ParsePorts custom: %v", err)
	}
	want := []int{22, 443, 8443}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParsePorts custom = %v, want %v", got, want)
	}

	if _, err := ParsePorts("99999"); err == nil {
		t.Errorf("expected error for invalid port 99999")
	}
}

func TestScanBuiltin(t *testing.T) {
	openSet := map[string]bool{
		"192.0.2.1:443":  true,
		"192.0.2.1:22":   true,
		"192.0.2.2:8443": true,
	}

	cfg := Config{
		Ports:       []int{22, 443, 8443},
		Concurrency: 4,
		Timeout:     200 * time.Millisecond,
		Dialer: func(_ context.Context, _, addr string) (net.Conn, error) {
			if openSet[addr] {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}
			return nil, errors.New("connection refused")
		},
	}

	res, err := Scan(context.Background(), []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, cfg)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	want := map[string][]int{
		"192.0.2.1": {22, 443},
		"192.0.2.2": {8443},
	}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("Scan = %v, want %v", res, want)
	}
}

func TestParseNaabuOutput(t *testing.T) {
	buf := bytes.NewBufferString("192.0.2.1:8443\n192.0.2.1:443\n192.0.2.1:443\n[2001:db8::1]:22\ninvalid\n")
	got := ParseNaabuOutput(buf)
	want := map[string][]int{
		"192.0.2.1":   {443, 8443},
		"2001:db8::1": {22},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseNaabuOutput = %v, want %v", got, want)
	}
}
