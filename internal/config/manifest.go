package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"path/filepath"
)

// ServerSourcesUnchanged checks the loaded source set without decoding YAML.
// A changed source must still pass the complete two-manifest load path.
func ServerSourcesUnchanged(configuration ServerConfig) (bool, error) {
	manifest, err := serverSourceManifest(configuration)
	if err != nil {
		return false, err
	}
	return hex.EncodeToString(manifest.digest[:]) == configuration.SourceDigest, nil
}

type sourceManifest struct {
	digest [sha256.Size]byte
}

func newSourceDigest(path string, data []byte) hash.Hash {
	hasher := sha256.New()
	if path != "" {
		addSource(hasher, filepath.Clean(path), data)
	}
	return hasher
}

func addSource(hasher hash.Hash, name string, data []byte) {
	digest := sha256.Sum256(data)
	hasher.Write([]byte(name))
	hasher.Write([]byte{0})
	hasher.Write(digest[:])
}

func serverSourceManifest(configuration ServerConfig) (sourceManifest, error) {
	manifest := sourceManifest{}
	var data []byte
	if configuration.SourcePath != "" {
		var err error
		data, err = readConfigurationFile(configuration.SourcePath)
		if err != nil {
			return manifest, err
		}
	}
	hasher := newSourceDigest(configuration.SourcePath, data)
	baseDirectory := "."
	if configuration.SourcePath != "" {
		baseDirectory = filepath.Dir(configuration.SourcePath)
	}
	paths := []string{
		resolveConfigurationPath(baseDirectory, configuration.Authentication.GovernedClientsPath),
		resolveConfigurationPath(baseDirectory, configuration.Authentication.ManagedClientsPath),
	}
	for _, directory := range paths {
		if err := scanAuthenticationFiles(directory, hasher, nil); err != nil {
			return manifest, err
		}
	}
	copy(manifest.digest[:], hasher.Sum(nil))
	return manifest, nil
}

// Reuse one root per directory while preserving the file identity checks.
// Hash exactly the bytes passed to the decoder, including each file only once.
func scanAuthenticationFiles(directory string, hasher hash.Hash, decode func(string, []byte) error) error {
	if directory == "" {
		return nil
	}
	root, err := openAuthenticationRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	files, err := authenticationFiles(root)
	if err != nil {
		return err
	}
	if hasher != nil {
		hasher.Write([]byte(filepath.Clean(directory)))
		hasher.Write([]byte{0})
	}
	var total int
	for _, file := range files {
		data, err := readRootAuthenticationFile(root, file)
		if err != nil {
			return err
		}
		total += len(data)
		if total > maxAuthenticationTotalBytes {
			return fmt.Errorf("authentication directory %q exceeds %d total bytes", directory, maxAuthenticationTotalBytes)
		}
		if hasher != nil {
			addSource(hasher, file.Name(), data)
		}
		if decode != nil {
			if err := decode(filepath.Join(directory, file.Name()), data); err != nil {
				return err
			}
		}
	}
	return nil
}
