//go:build ignore

// Re-grades an existing pqscout JSON report under one or more policies without re-probing.
//
//	go run ./scripts/regrade_report.go -in report.json -policy nist,nist-hva
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/policy"
)

func main() {
	inPath := flag.String("in", "", "pqscout JSON report path")
	policies := flag.String("policy", "nist,nist-hva", "comma-separated built-in policies to compare")
	flag.Parse()
	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "usage: go run ./scripts/regrade_report.go -in report.json [-policy nist,nist-hva]")
		os.Exit(2)
	}

	data, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read: %v\n", err)
		os.Exit(1)
	}
	var report model.ScanReport
	if err := json.Unmarshal(data, &report); err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}

	now := time.Now().UTC()
	if !report.Metadata.ScannedAt.IsZero() {
		now = report.Metadata.ScannedAt.UTC()
	}

	for _, name := range strings.Split(*policies, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		pol, err := policy.Load(name, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy %s: %v\n", name, err)
			os.Exit(1)
		}

		counts := map[string]int{}
		risk := map[string]int{}
		overall := map[string]int{}
		auth := map[string]int{}
		hygiene := map[string]int{}
		kex := map[string]int{}

		for _, ep := range report.Endpoints {
			g := policy.Evaluate(ep, pol, now)
			overall[string(g.Overall)]++
			risk[string(g.Risk.Level)]++
			auth[string(g.AuthLifetime.Status)]++
			hygiene[string(g.ClassicalHygiene.Status)]++
			kex[string(g.KEXHNDL.Status)]++
			counts["total"]++
		}

		fmt.Printf("\n== policy %s (endpoints=%d) ==\n", name, counts["total"])
		fmt.Printf("overall: %v\n", overall)
		fmt.Printf("risk:    %v\n", risk)
		fmt.Printf("kex:     %v\n", kex)
		fmt.Printf("auth:    %v\n", auth)
		fmt.Printf("hygiene: %v\n", hygiene)
	}
}
