package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func TestWriteCBOM_CycloneDX16StructureAndDependencies(t *testing.T) {
	rep := sampleCBOMReport()
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, rep); err != nil {
		t.Fatalf("WriteCBOM: %v", err)
	}

	var bom cdxBOM
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatalf("json.Unmarshal CBOM: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Fatalf("format=%q spec=%q, want CycloneDX 1.6", bom.BOMFormat, bom.SpecVersion)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") {
		t.Errorf("serialNumber = %q, want urn:uuid:...", bom.SerialNumber)
	}
	if len(bom.Services) != 2 {
		t.Fatalf("services = %d, want 2 deduplicated services", len(bom.Services))
	}
	if len(bom.Dependencies) != 2 {
		t.Fatalf("dependencies = %d, want 2", len(bom.Dependencies))
	}

	compByRef := make(map[string]cdxComponent, len(bom.Components))
	for _, c := range bom.Components {
		if c.Type != "cryptographic-asset" {
			t.Errorf("component %q has type %q, want cryptographic-asset", c.BOMRef, c.Type)
		}
		compByRef[c.BOMRef] = c
	}

	// Verify key crypto assets exist with proper assetTypes and PQC security levels.
	mlkem, ok := compByRef["crypto:alg:tls-kex:X25519MLKEM768"]
	if !ok {
		t.Fatal("missing X25519MLKEM768 component")
	}
	if mlkem.CryptoProperties == nil || mlkem.CryptoProperties.AlgorithmProperties == nil ||
		mlkem.CryptoProperties.AlgorithmProperties.Primitive != "kem" ||
		mlkem.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel == nil ||
		*mlkem.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 {
		t.Errorf("unexpected X25519MLKEM768 cryptoProperties: %+v", mlkem.CryptoProperties)
	}

	certComp, ok := compByRef["crypto:cert:"+strings.Repeat("a", 64)]
	if !ok {
		t.Fatal("missing leaf certificate component")
	}
	if certComp.CryptoProperties.AssetType != "certificate" || certComp.CryptoProperties.CertificateProperties.SubjectName != "CN=app.example.com" {
		t.Errorf("unexpected cert component: %+v", certComp.CryptoProperties)
	}

	if _, ok := compByRef["crypto:ssh-hostkey:SHA256:abc123"]; !ok {
		t.Error("missing SSH host key related-crypto-material component")
	}

	// Every dependency reference must point to a real component.
	for _, dep := range bom.Dependencies {
		if len(dep.DependsOn) == 0 {
			t.Errorf("service %q has empty dependsOn", dep.Ref)
		}
		for _, target := range dep.DependsOn {
			if _, ok := compByRef[target]; !ok {
				t.Errorf("dependency %q -> %q references missing component", dep.Ref, target)
			}
		}
	}
}

func TestWriteCBOM_DeterministicAndEmpty(t *testing.T) {
	rep := sampleCBOMReport()
	var a, b bytes.Buffer
	if err := WriteCBOM(&a, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteCBOM(&b, rep); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("WriteCBOM output is not deterministic")
	}

	var empty bytes.Buffer
	if err := WriteCBOM(&empty, model.ScanReport{}); err != nil {
		t.Fatalf("WriteCBOM empty: %v", err)
	}
	if !strings.Contains(empty.String(), `"bomFormat": "CycloneDX"`) {
		t.Errorf("empty CBOM missing bomFormat: %s", empty.String())
	}
}
