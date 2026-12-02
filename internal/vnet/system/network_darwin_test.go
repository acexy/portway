//go:build darwin

package system

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/acexy/golang-toolkit/util/json"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDarwinAuthorizationNoticeWithoutTerminalColor(t *testing.T) {
	var output bytes.Buffer
	writeDarwinAuthorizationNotice(&output, "VNet ready", "32")
	if output.String() != "VNet ready\n" {
		t.Fatalf("unexpected authorization notice: %q", output.String())
	}
}

func TestDarwinRouteSnapshotIncludesDefaultAndHostRoutes(t *testing.T) {
	defaultRoute := &route.RouteMessage{Addrs: make([]route.Addr, syscall.RTAX_MAX)}
	defaultRoute.Addrs[syscall.RTAX_DST] = &route.Inet4Addr{}
	defaultRoute.Addrs[syscall.RTAX_NETMASK] = &route.Inet4Addr{}
	hostRoute := &route.RouteMessage{Index: 17, Flags: syscall.RTF_HOST, Addrs: make([]route.Addr, syscall.RTAX_MAX)}
	hostRoute.Addrs[syscall.RTAX_DST] = &route.Inet4Addr{IP: [4]byte{172, 20, 1, 2}}
	prefixes, err := parseDarwinNetworkRoutes([]route.Message{defaultRoute, hostRoute})
	if err != nil || len(prefixes) != 2 || prefixes[0].Bits() != 0 || prefixes[1].Bits() != 32 ||
		prefixes[1].interfaceIndex != 17 || prefixes[1].routeFlags != syscall.RTF_HOST {
		t.Fatalf("route prefixes = %v, error = %v", prefixes, err)
	}
	defaultRoute.Addrs[syscall.RTAX_NETMASK] = nil
	if _, err := parseDarwinNetworkRoutes([]route.Message{defaultRoute}); err == nil {
		t.Fatal("missing route mask was accepted")
	}
}

func TestDarwinManualNetworkManagementIsUnavailable(t *testing.T) {
	if ManualNetworkManagementSupported() {
		t.Fatal("macOS must manage its process-owned utun during run")
	}
}

func TestDarwinHelperRejectsInvalidInvocation(t *testing.T) {
	handled, err := RunPlatformHelper([]string{darwinHelperCommand})
	if !handled || err == nil {
		t.Fatal("expected hidden helper command with missing arguments to be rejected")
	}
}

func TestValidateDarwinHelperSocket(t *testing.T) {
	directory, err := os.MkdirTemp("/tmp", "portway-vnetwork-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "helper.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateDarwinHelperSocket(path, os.Getuid()); err != nil {
		t.Fatalf("validate helper socket: %v", err)
	}
}

func TestDarwinHelperPreservesNetworkConflict(t *testing.T) {
	response := darwinHelperResponse{Error: "conflict_kind=route interface_name=utun7 network_agent=example", ForeignResource: true}
	encoded, err := json.ToBytesError(response)
	if err != nil {
		t.Fatal(err)
	}
	var decoded darwinHelperResponse
	if err := json.ParseBytesError(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(decoded.networkError(), ErrForeignResource) || !strings.Contains(decoded.networkError().Error(), response.Error) {
		t.Fatalf("lost conflict category: %v", decoded.networkError())
	}
	response.ForeignResource = false
	if errors.Is(response.networkError(), ErrForeignResource) {
		t.Fatal("ordinary helper failure classified as conflict")
	}
}

func TestDarwinManagedDeviceWaitsAfterClose(t *testing.T) {
	descriptors, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(descriptors[1])
	device, err := newDarwinDevice(descriptors[0], "test-utun")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	checks := 0
	managed := &darwinManagedDevice{Device: device, removed: func() (bool, error) {
		checks++
		if _, err := device.WritePacket([]byte{1}); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("checked removal before closing FD: %v", err)
		}
		return checks == 2, nil
	}}
	if err := managed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := managed.Close(); err != nil || checks != 2 {
		t.Fatalf("close not idempotent: checks=%d err=%v", checks, err)
	}
}

func TestDarwinNetworkAgentPrefersNetworkExtension(t *testing.T) {
	output := "\tagent domain:System type:Other\n\tagent domain:NetworkExtension type:VPN flags:0x1 desc:\"Example VPN\"\n"
	if got := darwinNetworkAgent(output); got != "NetworkExtension type:VPN flags:0x1 desc:\"Example VPN\"" {
		t.Fatalf("unexpected agent: %q", got)
	}
	if got := darwinNetworkAgent("utun7: flags=8051"); got != "" {
		t.Fatalf("attributed a generic interface: %q", got)
	}
}
