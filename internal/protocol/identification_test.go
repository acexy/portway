package protocol

import (
	"strings"
	"testing"
)

func TestValidateClientIdentification(t *testing.T) {
	valid := ClientIdentification{
		Product:  ProductClient,
		Version:  "v0.0.1",
		OS:       OperatingSystemDarwin,
		Arch:     ArchitectureARM64,
		Hostname: "jaide-mac",
	}
	if err := ValidateClientIdentification(valid); err != nil {
		t.Fatalf("ValidateClientIdentification() error = %v", err)
	}

	for name, change := range map[string]func(*ClientIdentification){
		"wrong product":                func(id *ClientIdentification) { id.Product = ProductServer },
		"empty version":                func(id *ClientIdentification) { id.Version = "" },
		"unsupported operating system": func(id *ClientIdentification) { id.OS = "plan9" },
		"unsupported architecture":     func(id *ClientIdentification) { id.Arch = "386" },
		"unsupported platform":         func(id *ClientIdentification) { id.OS = OperatingSystemWindows },
		"hostname control character":   func(id *ClientIdentification) { id.Hostname = "host\nname" },
		"hostname too long":            func(id *ClientIdentification) { id.Hostname = strings.Repeat("a", maxHostnameLength+1) },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := valid
			change(&invalid)
			if err := ValidateClientIdentification(invalid); err == nil {
				t.Fatal("invalid identification accepted")
			}
		})
	}
}

func TestValidateServerIdentification(t *testing.T) {
	if err := ValidateServerIdentification(ServerIdentification{
		Product: ProductServer,
		Version: "development",
	}); err != nil {
		t.Fatalf("ValidateServerIdentification() error = %v", err)
	}
	if err := ValidateServerIdentification(ServerIdentification{
		Product: ProductClient,
		Version: "v0.0.1",
	}); err == nil {
		t.Fatal("ValidateServerIdentification() error = nil")
	}
}
