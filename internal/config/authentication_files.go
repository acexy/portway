package config

import (
	"bytes"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/acexy/portway/internal/authentication"
)

// BuildAuthenticationSnapshot builds the immutable runtime authentication index.
func BuildAuthenticationSnapshot(configuration ServerConfig) (*authentication.Snapshot, error) {
	records := make(
		[]authentication.Record,
		0,
		1+len(configuration.GovernedClients)+len(configuration.ManagedClients),
	)
	sharedToken := ""
	if configuration.Authentication.SharedToken != nil {
		sharedToken = *configuration.Authentication.SharedToken
	}
	if sharedToken != "" {
		records = append(records, authentication.Record{
			Context: authentication.Context{Mode: authentication.ModeShared},
			Token:   sharedToken,
		})
	}
	for _, client := range configuration.GovernedClients {
		records = append(records, authentication.Record{
			Context: authentication.Context{
				Mode:     authentication.ModeGoverned,
				ClientID: client.Authentication.ClientID,
			},
			Token: client.Authentication.Token,
		})
	}
	for _, client := range configuration.ManagedClients {
		records = append(records, authentication.Record{
			Context: authentication.Context{
				Mode:     authentication.ModeManaged,
				ClientID: client.Authentication.ClientID,
			},
			Token: client.Authentication.Token,
		})
	}
	return authentication.NewSnapshot(records)
}

func loadServerAuthenticationFiles(configuration *ServerConfig, manifest hash.Hash) error {
	baseDirectory := "."
	if configuration.SourcePath != "" {
		baseDirectory = filepath.Dir(configuration.SourcePath)
	}
	governedClients, err := loadGovernedClients(
		resolveConfigurationPath(baseDirectory, configuration.Authentication.GovernedClientsPath), manifest,
	)
	if err != nil {
		return err
	}
	managedClients, err := loadManagedClients(
		resolveConfigurationPath(baseDirectory, configuration.Authentication.ManagedClientsPath), manifest,
	)
	if err != nil {
		return err
	}
	for clientID := range governedClients {
		if _, duplicate := managedClients[clientID]; duplicate {
			return fmt.Errorf("client_id %q is configured in both governed and managed modes", clientID)
		}
	}
	configuration.GovernedClients = governedClients
	configuration.ManagedClients = managedClients
	if err := validateManagedClientConflicts(managedClients, configuration.Proxies.Mirror); err != nil {
		return err
	}
	if _, err := BuildAuthenticationSnapshot(*configuration); err != nil {
		return err
	}
	return nil
}

func resolveConfigurationPath(baseDirectory string, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDirectory, path)
}

func loadGovernedClients(path string, manifest hash.Hash) (map[string]GovernedClientConfig, error) {
	clients := make(map[string]GovernedClientConfig)
	err := scanAuthenticationFiles(path, manifest, func(file string, data []byte) error {
		client := GovernedClientConfig{
			Permissions: GovernedPermissions{
				Proxies: GovernedProxyPermissions{
					Limits: DefaultProxyPermissionLimits(),
				},
				Forwards: GovernedForwardPermissions{
					Limits: DefaultForwardPermissionLimits(),
				},
			},
		}
		if err := decodeYAML(file, bytes.NewReader(data), &client); err != nil {
			return err
		}
		applyGovernedPermissionDefaults(&client.Permissions)
		clientID := client.Authentication.ClientID
		if err := validateAuthenticationClientFile(file, clientID, client.Authentication.Token); err != nil {
			return err
		}
		if err := validateGovernedPermissions(client.Permissions); err != nil {
			return fmt.Errorf("validate governed client %q: %w", clientID, err)
		}
		if _, duplicate := clients[clientID]; duplicate {
			return fmt.Errorf("client_id %q is duplicated", clientID)
		}
		clients[clientID] = client
		return nil
	})
	if err != nil {
		return nil, err
	}
	return clients, nil
}

func loadManagedClients(path string, manifest hash.Hash) (map[string]ManagedClientConfig, error) {
	clients := make(map[string]ManagedClientConfig)
	err := scanAuthenticationFiles(path, manifest, func(file string, data []byte) error {
		var client ManagedClientConfig
		if err := decodeYAML(file, bytes.NewReader(data), &client); err != nil {
			return err
		}
		clientID := client.Authentication.ClientID
		if err := validateAuthenticationClientFile(file, clientID, client.Authentication.Token); err != nil {
			return err
		}
		if client.Configuration.Revision == 0 {
			return fmt.Errorf(
				"validate managed client %q: configuration.revision must be greater than zero",
				clientID,
			)
		}
		if err := ValidateManagedConfiguration(client.Configuration); err != nil {
			return fmt.Errorf("validate managed client %q: %w", clientID, err)
		}
		if err := validateForwardRules(
			"permissions.forwards.rules",
			client.Permissions.Forwards.Rules,
		); err != nil {
			return fmt.Errorf("validate managed client %q: %w", clientID, err)
		}
		if len(client.Configuration.Forwards) == 0 &&
			len(client.Permissions.Forwards.Rules) != 0 {
			return fmt.Errorf(
				"validate managed client %q: permissions.forwards.rules must be empty without configuration.forwards",
				clientID,
			)
		}
		if _, duplicate := clients[clientID]; duplicate {
			return fmt.Errorf("client_id %q is duplicated", clientID)
		}
		clients[clientID] = client
		return nil
	})
	if err != nil {
		return nil, err
	}
	return clients, nil
}

func openAuthenticationRoot(path string) (*os.Root, error) {
	directoryInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect authentication directory %q: %w", path, err)
	}
	if directoryInfo.Mode()&os.ModeSymlink != 0 || !directoryInfo.IsDir() {
		return nil, fmt.Errorf(
			"authentication directory %q must be a directory without symbolic links",
			path,
		)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open authentication directory %q: %w", path, err)
	}
	opened, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("inspect opened authentication directory %q: %w", path, err)
	}
	if !os.SameFile(directoryInfo, opened) {
		root.Close()
		return nil, fmt.Errorf("authentication directory %q changed while opening", path)
	}
	return root, nil
}

func authenticationFiles(root *os.Root) ([]os.FileInfo, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open authentication directory %q: %w", root.Name(), err)
	}
	defer directory.Close()

	// Ignore unrelated entries without retaining the whole directory in memory.
	var files []os.FileInfo
	var totalBytes int64
	for {
		entries, err := directory.ReadDir(128)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read authentication directory %q: %w", root.Name(), err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if filepath.Ext(name) != ".yaml" {
				continue
			}
			if len(files) >= maxAuthenticationFiles {
				return nil, fmt.Errorf("authentication directory %q exceeds %d YAML files", root.Name(), maxAuthenticationFiles)
			}
			info, err := root.Lstat(name)
			if err != nil {
				return nil, fmt.Errorf("inspect authentication file %q: %w", name, err)
			}
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("authentication file %q must be a regular file without symbolic links", filepath.Join(root.Name(), name))
			}
			if info.Size() > maxAuthenticationFileBytes {
				return nil, fmt.Errorf("authentication file %q exceeds %d bytes", name, maxAuthenticationFileBytes)
			}
			totalBytes += info.Size()
			if totalBytes > maxAuthenticationTotalBytes {
				return nil, fmt.Errorf("authentication directory %q exceeds %d total bytes", root.Name(), maxAuthenticationTotalBytes)
			}
			files = append(files, info)
		}
	}
	slices.SortFunc(files, func(left, right os.FileInfo) int {
		return strings.Compare(left.Name(), right.Name())
	})
	return files, nil
}

func readRootAuthenticationFile(root *os.Root, before os.FileInfo) ([]byte, error) {
	name := before.Name()
	path := filepath.Join(root.Name(), name)
	file, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open authentication file %q: %w", path, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened authentication file %q: %w", path, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) || before.Size() != opened.Size() ||
		!before.ModTime().Equal(opened.ModTime()) {
		return nil, fmt.Errorf("authentication file %q changed while opening", path)
	}

	data, err := io.ReadAll(io.LimitReader(file, maxAuthenticationFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read authentication file %q: %w", path, err)
	}
	if len(data) > maxAuthenticationFileBytes {
		return nil, fmt.Errorf(
			"authentication file %q exceeds %d bytes",
			name,
			maxAuthenticationFileBytes,
		)
	}
	after, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect read authentication file %q: %w", path, err)
	}
	if !os.SameFile(opened, after) || opened.Size() != after.Size() ||
		!opened.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("authentication file %q changed while reading", path)
	}
	return data, nil
}

func validateAuthenticationClientFile(path string, clientID string, token string) error {
	if err := ValidateClientID(clientID); err != nil {
		return fmt.Errorf("validate authentication file %q: %w", path, err)
	}
	if err := validateToken(token); err != nil {
		return fmt.Errorf("authentication file %q token: %w", path, err)
	}
	return nil
}
