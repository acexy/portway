package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadClient loads a client configuration and overlays it on safe defaults.
func LoadClient(path string) (ClientConfig, error) {
	configuration := DefaultClient()
	data, err := readConfigurationFile(path)
	if err != nil {
		return ClientConfig{}, err
	}
	if err := decodeYAML(path, data, &configuration); err != nil {
		return ClientConfig{}, err
	}
	resolveConfigurationPaths(path, &configuration.Transport.QUIC.CAFile)
	if err := validateClient(configuration); err != nil {
		return ClientConfig{}, err
	}
	return configuration, nil
}

// LoadServer loads a server configuration and overlays it on safe defaults.
func LoadServer(path string) (ServerConfig, error) {
	configuration := DefaultServer()
	data, err := readConfigurationFile(path)
	if err != nil {
		return ServerConfig{}, err
	}
	configuration.SourcePath = path
	if err := decodeYAML(path, data, &configuration); err != nil {
		return ServerConfig{}, err
	}
	resolveConfigurationPaths(path,
		&configuration.Authentication.GovernedClientsDir, &configuration.Authentication.ManagedClientsDir,
		&configuration.Security.IPDenyFile,
		&configuration.Transport.QUIC.CertFile, &configuration.Transport.QUIC.KeyFile,
	)
	for index := range configuration.Proxies.HTTP.Listeners.HTTPS.Certificates {
		certificate := &configuration.Proxies.HTTP.Listeners.HTTPS.Certificates[index]
		resolveConfigurationPaths(path, &certificate.CertFile, &certificate.KeyFile)
	}
	if err := validateServer(configuration); err != nil {
		return ServerConfig{}, err
	}
	manifest := newSourceDigest(configuration.SourcePath, data)
	if err := loadServerAuthenticationFiles(&configuration, manifest); err != nil {
		return ServerConfig{}, err
	}
	if err := ValidateProxyMirrorConfiguration(configuration); err != nil {
		return ServerConfig{}, err
	}
	if err := validateConfiguredPublicSchemeAvailability(configuration); err != nil {
		return ServerConfig{}, err
	}
	if err := validateForwardConfiguration(configuration); err != nil {
		return ServerConfig{}, err
	}
	if err := validateVirtualNetworkManagedClients(configuration); err != nil {
		return ServerConfig{}, err
	}
	after, err := serverSourceManifest(configuration)
	if err != nil {
		return ServerConfig{}, err
	}
	if !bytes.Equal(manifest.Sum(nil), after.digest[:]) {
		return ServerConfig{}, errors.New("configuration files changed while loading")
	}
	configuration.SourceDigest = hex.EncodeToString(after.digest[:])
	return configuration, nil
}

// Resolve YAML paths once so startup, watches and reloads use the same files.
func resolveConfigurationPaths(sourcePath string, paths ...*string) {
	directory := filepath.Dir(sourcePath)
	for _, path := range paths {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(directory, *path)
		}
	}
}

func readConfigurationFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open configuration %q: %w", path, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat configuration %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configuration %q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigurationFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read configuration %q: %w", path, err)
	}
	if len(data) > maxConfigurationFileBytes {
		return nil, fmt.Errorf(
			"configuration %q exceeds %d bytes",
			path,
			maxConfigurationFileBytes,
		)
	}
	return data, nil
}

func decodeYAML[T any](path string, data []byte, destination *T) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	// Decoding into the pointer preserves defaults for mappings but lets us
	// distinguish an explicit null document from an empty mapping.
	if err := decoder.Decode(&destination); err != nil {
		return fmt.Errorf("decode configuration %q: %s", path, yamlDiagnostic(err))
	}
	if destination == nil {
		return fmt.Errorf("decode configuration %q: expected a YAML mapping", path)
	}

	var trailingDocument yaml.Node
	if err := decoder.Decode(&trailingDocument); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("decode configuration %q: multiple YAML documents are not allowed", path)
		}
		return fmt.Errorf("decode configuration %q: %s", path, yamlDiagnostic(err))
	}
	return nil
}

// yamlFieldError contains only schema names and a fixed validation message.
type yamlFieldError string

func (err yamlFieldError) Error() string { return string(err) }

// yaml.v3 includes raw scalars, keys and anchors in errors. Retain only the
// first location and schema information, never the original error chain.
func yamlDiagnostic(err error) string {
	if err == io.EOF {
		return "empty YAML document"
	}
	if field, ok := err.(yamlFieldError); ok {
		return string(field)
	}
	var line int
	if mismatch, ok := err.(*yaml.TypeError); ok && len(mismatch.Errors) > 0 {
		location, detail, _ := strings.Cut(mismatch.Errors[0], ": ")
		if _, scanErr := fmt.Sscanf(location, "line %d", &line); scanErr != nil {
			return "invalid YAML value"
		}
		switch {
		case strings.HasPrefix(detail, "cannot unmarshal "):
			if index := strings.LastIndex(detail, " into "); index >= 0 {
				return fmt.Sprintf("line %d: cannot unmarshal value%s", line, detail[index:])
			}
		case strings.HasPrefix(detail, "mapping key "):
			return fmt.Sprintf("line %d: duplicate key", line)
		case strings.HasPrefix(detail, "field "):
			return fmt.Sprintf("line %d: unknown field", line)
		}
		return fmt.Sprintf("line %d: invalid YAML value", line)
	}
	if _, scanErr := fmt.Sscanf(err.Error(), "yaml: line %d", &line); scanErr == nil {
		return fmt.Sprintf("line %d: invalid YAML syntax", line)
	}
	return "invalid YAML"
}
