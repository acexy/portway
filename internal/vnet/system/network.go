package system

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/vnet/packet"
)

const (
	// MTU leaves room for the peer frame and a QUIC Datagram on a minimum-size path.
	MTU                  = 1150
	LogicalInterfaceName = "portway0"
	manifestSchema       = 1
)

var (
	ErrForeignResource   = errors.New("foreign VNet resource")
	ErrStateMismatch     = errors.New("VNet state does not match its ownership manifest")
	ErrNetworkNotReady   = errors.New("VNet network configuration is not ready")
	ErrElevationRequired = errors.New("Windows VNet requires administrator authorization")
)

type NetworkRole string

const (
	NetworkRoleClient NetworkRole = "client"
	NetworkRoleServer NetworkRole = "server"
)

type NetworkSpec struct {
	Role     NetworkRole
	CIDR     string
	LocalIP  string
	ServerIP string
	MTU      uint16
	OwnerUID int
}

type NetworkStatus struct {
	Installed     bool
	InterfaceName string
	CIDR          string
	LocalIP       string
}

type ownershipManifest struct {
	SchemaVersion     int         `json:"schema_version"`
	InstallationID    string      `json:"installation_id"`
	Role              NetworkRole `json:"role"`
	LogicalName       string      `json:"logical_name"`
	PlatformInterface string      `json:"platform_interface"`
	CIDR              string      `json:"cidr"`
	LocalIP           string      `json:"local_ip"`
	ServerIP          string      `json:"server_ip"`
	MTU               uint16      `json:"mtu"`
}

type ownedDevice struct {
	Device
	lock      *os.File
	closeOnce sync.Once
	closeErr  error
}

func (device *ownedDevice) Close() error {
	device.closeOnce.Do(func() {
		deviceError := device.Device.Close()
		_ = unlockNetworkFile(device.lock)
		lockError := device.lock.Close()
		if deviceError != nil {
			device.closeErr = deviceError
		} else {
			device.closeErr = lockError
		}
	})
	return device.closeErr
}

func PrepareNetwork(spec NetworkSpec) (Device, error) {
	return PrepareNetworkContext(context.Background(), spec)
}

// PrepareNetworkContext cancels authorization and configuration when its assignment expires.
func PrepareNetworkContext(ctx context.Context, spec NetworkSpec) (Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.OwnerUID < 0 {
		spec.OwnerUID = platformOwnerID()
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return preparePlatformNetwork(ctx, spec)
}

func ManualNetworkManagementSupported() bool { return manualNetworkManagementSupported() }

// NetworkStatusSupported reports whether this platform supports safe offline inspection.
func NetworkStatusSupported() bool { return networkStatusSupported() }

// NetworkUninstallSupported reports whether this platform has a safe manual removal path.
func NetworkUninstallSupported() bool { return networkUninstallSupported() }

func RuntimeHelperSupported() bool { return runtimeHelperSupported() }

// PlatformSupported reports whether this executable can provide a VNet packet device.
func PlatformSupported() bool { return platformSupported() }

// RuntimeReprepareSupported reports whether a failed process-owned device can be recreated without new authorization.
func RuntimeReprepareSupported() bool { return runtimeReprepareSupported() }

func RunPlatformHelper(arguments []string) (bool, error) { return runPlatformHelper(arguments) }

func RepairNetwork(spec NetworkSpec) (Device, error) {
	if spec.OwnerUID < 0 {
		spec.OwnerUID = platformOwnerID()
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return repairPlatformNetwork(spec)
}

func InspectNetwork() (NetworkStatus, error) {
	if status, handled, err := inspectEphemeralNetwork(); handled {
		return status, err
	}
	manifest, err := readManifest()
	if errors.Is(err, os.ErrNotExist) {
		return NetworkStatus{}, nil
	}
	if err != nil {
		return NetworkStatus{}, err
	}
	if _, err := net.InterfaceByName(manifest.PlatformInterface); err != nil {
		return NetworkStatus{}, fmt.Errorf("%w: interface %s is missing", ErrStateMismatch, manifest.PlatformInterface)
	}
	if !interfaceMatchesManifest(manifest) {
		return NetworkStatus{}, fmt.Errorf("%w: interface configuration drifted", ErrStateMismatch)
	}
	return NetworkStatus{true, manifest.PlatformInterface, manifest.CIDR, manifest.LocalIP}, nil
}

func UninstallNetwork() (string, error) {
	if result, handled, err := uninstallEphemeralNetwork(); handled {
		return result, err
	}
	manifest, err := readManifest()
	if errors.Is(err, os.ErrNotExist) {
		if _, interfaceError := net.InterfaceByName(LogicalInterfaceName); interfaceError == nil {
			return "ForeignResource", ErrForeignResource
		}
		return "AlreadyAbsent", nil
	}
	if err != nil {
		return "StateMismatch", err
	}
	lock, err := os.Open(manifestPath())
	if err != nil {
		return "StateMismatch", err
	}
	defer lock.Close()
	if err := lockNetworkFile(lock, true); err != nil {
		return "InUse", fmt.Errorf("VNet network is in use")
	}
	defer unlockNetworkFile(lock)
	if _, err := net.InterfaceByName(manifest.PlatformInterface); err != nil {
		return "StateMismatch", fmt.Errorf("%w: interface %s is missing", ErrStateMismatch, manifest.PlatformInterface)
	}
	if !interfaceMatchesManifest(manifest) {
		return "StateMismatch", fmt.Errorf("%w: interface configuration drifted", ErrStateMismatch)
	}
	if err := uninstallPlatformNetwork(manifest); err != nil {
		return "PartialFailure", err
	}
	if err := privilegedCommand("rm", manifestPath()).Run(); err != nil {
		return "PartialFailure", fmt.Errorf("remove VNet ownership manifest: %w", err)
	}
	return "Removed", nil
}

// UninstallNetworkAuthorized requests platform authorization when required and
// returns the same stable result as UninstallNetwork to the original process.
func UninstallNetworkAuthorized() (string, error) {
	return uninstallNetworkAuthorized()
}

func OpenInstalledNetwork(spec NetworkSpec) (Device, error) {
	lock, err := os.Open(manifestPath())
	if err != nil {
		return nil, err
	}
	if err := lockNetworkFile(lock, false); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock VNet ownership manifest: %w", err)
	}
	manifest, err := readManifest()
	if err != nil || !networkSpecMatchesManifest(spec, manifest) || !interfaceMatchesManifest(manifest) {
		_ = unlockNetworkFile(lock)
		_ = lock.Close()
		return nil, errors.Join(ErrStateMismatch, err)
	}
	device, err := OpenDevice()
	if err != nil {
		_ = unlockNetworkFile(lock)
		_ = lock.Close()
		return nil, err
	}
	return &ownedDevice{Device: device, lock: lock}, nil
}

func installManifest(ctx context.Context, spec NetworkSpec, interfaceName, identifier string) error {
	manifest := ownershipManifest{manifestSchema, identifier, spec.Role,
		LogicalInterfaceName, interfaceName, spec.CIDR, spec.LocalIP, spec.ServerIP, spec.MTU}
	data, err := json.ToBytesError(manifest)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp("", "portway-vnet-manifest-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err = temporary.Chmod(0600); err == nil {
		_, err = temporary.Write(data)
	}
	closeError := temporary.Close()
	if err != nil {
		return err
	}
	if closeError != nil {
		return closeError
	}
	if err := privilegedCommandContext(ctx, "mkdir", "-p", filepath.Dir(manifestPath())).Run(); err != nil {
		return err
	}
	if err := privilegedCommandContext(ctx, "install", "-o", "root", "-g", platformRootGroup(), "-m", "0644", name, manifestPath()).Run(); err != nil {
		return fmt.Errorf("install VNet ownership manifest: %w", err)
	}
	return nil
}

func readManifest() (ownershipManifest, error) {
	info, err := os.Lstat(manifestPath())
	if err != nil {
		return ownershipManifest{}, err
	}
	if !safeManifestFile(info) {
		return ownershipManifest{}, fmt.Errorf("%w: unsafe ownership manifest permissions", ErrStateMismatch)
	}
	data, err := os.ReadFile(manifestPath())
	if err != nil {
		return ownershipManifest{}, err
	}
	var manifest ownershipManifest
	if err := json.ParseBytesError(data, &manifest); err != nil {
		return ownershipManifest{}, fmt.Errorf("%w: invalid ownership manifest", ErrStateMismatch)
	}
	if manifest.SchemaVersion != manifestSchema || manifest.LogicalName != LogicalInterfaceName ||
		manifest.PlatformInterface == "" || (manifest.Role != NetworkRoleClient && manifest.Role != NetworkRoleServer) {
		return ownershipManifest{}, fmt.Errorf("%w: invalid ownership manifest identity", ErrStateMismatch)
	}
	identifier, identifierError := hex.DecodeString(manifest.InstallationID)
	spec := NetworkSpec{
		Role: manifest.Role, CIDR: manifest.CIDR, LocalIP: manifest.LocalIP,
		ServerIP: manifest.ServerIP, MTU: manifest.MTU,
	}
	if identifierError != nil || len(identifier) != 16 || spec.Validate() != nil {
		return ownershipManifest{}, fmt.Errorf("%w: invalid ownership manifest contents", ErrStateMismatch)
	}
	return manifest, nil
}

func interfaceMatchesManifest(manifest ownershipManifest) bool {
	if !platformIdentityMatches(manifest) {
		return false
	}
	return interfaceConfigurationMatches(manifest)
}

func networkSpecMatchesManifest(spec NetworkSpec, manifest ownershipManifest) bool {
	return manifest.Role == spec.Role && manifest.CIDR == spec.CIDR && manifest.LocalIP == spec.LocalIP &&
		manifest.ServerIP == spec.ServerIP && manifest.MTU == spec.MTU
}

func interfaceConfigurationMatches(manifest ownershipManifest) bool {
	interfaceValue, err := net.InterfaceByName(manifest.PlatformInterface)
	if err != nil || interfaceValue.MTU != int(manifest.MTU) {
		return false
	}
	prefix, err := netip.ParsePrefix(manifest.CIDR)
	if err != nil {
		return false
	}
	addresses, err := interfaceValue.Addrs()
	if err != nil {
		return false
	}
	expected := manifest.LocalIP + "/" + fmt.Sprint(prefix.Bits())
	found := false
	for _, address := range addresses {
		if address.String() == expected {
			found = true
			continue
		}
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil || prefix.Addr().Is4() || !prefix.Addr().IsLinkLocalUnicast() {
			return false
		}
	}
	return found
}

// Validate checks the same host constraints before assignment and privileged setup.
func (spec NetworkSpec) Validate() error {
	network, err := packet.ParseNetwork(spec.CIDR)
	if err != nil {
		return fmt.Errorf("VNet CIDR %w", err)
	}
	local, localError := network.ParseHost(spec.LocalIP)
	server, serverError := network.ParseHost(spec.ServerIP)
	if localError != nil || serverError != nil || spec.MTU < 576 ||
		(spec.Role != NetworkRoleClient && spec.Role != NetworkRoleServer) ||
		(spec.Role == NetworkRoleServer) != (local == server) {
		return errors.New("invalid VNet system network specification")
	}
	return nil
}

func interactiveTerminalAvailable() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
