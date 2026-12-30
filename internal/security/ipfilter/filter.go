// Package ipfilter provides server-wide source IP deny-list enforcement.
package ipfilter

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"

	"github.com/acexy/portway/internal/logging"
)

const (
	reloadInterval         = 3 * time.Second
	headerErrorLogInterval = time.Minute
	denyLogInterval        = time.Minute
	maxFileSize            = 4 * 1024 * 1024
	maxRuleCount           = 100000
	readLimit              = maxFileSize + 1
)

type ruleSnapshot struct {
	prefixes *bart.Lite
	digest   [sha256.Size]byte
}

type trackedSource struct {
	address netip.Addr
	close   func()
}

// Filter owns one immutable deny-list snapshot, its watcher, and active source
// registrations that must be closed when a new rule starts matching.
type Filter struct {
	logger             *logging.Logger
	path               string
	snapshot           atomic.Pointer[ruleSnapshot]
	mutex              sync.Mutex
	nextSourceID       uint64
	sources            map[uint64]trackedSource
	lastError          string
	lastHeaderErrorLog atomic.Int64
	lastDenyLog        atomic.Int64
	deniedSinceLog     atomic.Uint64
	cancel             context.CancelFunc
	waitGroup          sync.WaitGroup
}

func (filter *Filter) logInvalidHTTPHeader(err error) {
	now := time.Now().UnixNano()
	previous := filter.lastHeaderErrorLog.Load()
	if previous != 0 &&
		time.Duration(now-previous) < headerErrorLogInterval {
		return
	}
	if !filter.lastHeaderErrorLog.CompareAndSwap(previous, now) {
		return
	}
	filter.logger.WarnWithFields(
		"invalid HTTP client IP header; closing connection",
		err,
		map[string]any{
			"event":      "http_client_ip_header_rejected",
			"error_code": "invalid_client_ip_header",
		},
	)
}

// New validates the initial file before starting its context-owned watcher.
// An empty path disables filtering and starts no watcher.
func New(
	ctx context.Context,
	logger *logging.Logger,
	path string,
) (*Filter, error) {
	filterContext, cancel := context.WithCancel(ctx)
	filter := &Filter{
		logger:  logger,
		path:    path,
		sources: make(map[uint64]trackedSource),
		cancel:  cancel,
	}
	if path == "" {
		filter.snapshot.Store(&ruleSnapshot{prefixes: &bart.Lite{}})
		return filter, nil
	}
	snapshot, err := loadSnapshot(path, nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("load source IP deny file %q: %w", path, err)
	}
	filter.snapshot.Store(snapshot)
	filter.logger.InfoWithFields("source IP deny list loaded", map[string]any{
		"event": "ip_deny_list_loaded",
		"file":  path,
		"rules": snapshot.prefixes.Size(),
	})
	filter.waitGroup.Go(func() { filter.watch(filterContext) })
	return filter, nil
}

// Close stops the watcher. Connection ownership remains with each listener.
func (filter *Filter) Close() {
	filter.cancel()
	filter.waitGroup.Wait()
}

// Enabled reports whether a deny-list file was configured.
func (filter *Filter) Enabled() bool {
	return filter != nil && filter.path != ""
}

// Denied reports whether a parsed source address matches the current snapshot.
func (filter *Filter) Denied(address netip.Addr) bool {
	return filter.DeniedFor(address, "unknown")
}

// DeniedFor reports a deny match and records a bounded ingress-aware warning.
func (filter *Filter) DeniedFor(address netip.Addr, ingress string) bool {
	if !address.IsValid() {
		return true
	}
	address = address.WithZone("").Unmap()
	denied := filter.snapshot.Load().prefixes.Contains(address)
	if denied {
		filter.recordDenied(address, ingress)
	}
	return denied
}

// Register records a live connection source and returns an idempotent release
// function. A denied source is rejected without registration.
func (filter *Filter) Register(
	address netip.Addr,
	closeConnection func(),
) (release func(), allowed bool) {
	return filter.RegisterFor(address, "unknown", closeConnection)
}

// RegisterFor tracks a live source and classifies deny logs by ingress.
func (filter *Filter) RegisterFor(
	address netip.Addr,
	ingress string,
	closeConnection func(),
) (release func(), allowed bool) {
	if !filter.Enabled() {
		return func() {}, true
	}
	if !address.IsValid() || closeConnection == nil {
		return func() {}, false
	}
	address = address.WithZone("").Unmap()
	filter.mutex.Lock()
	if filter.snapshot.Load().prefixes.Contains(address) {
		filter.mutex.Unlock()
		filter.recordDenied(address, ingress)
		return func() {}, false
	}
	filter.nextSourceID++
	sourceID := filter.nextSourceID
	filter.sources[sourceID] = trackedSource{
		address: address,
		close:   closeConnection,
	}
	filter.mutex.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			filter.mutex.Lock()
			delete(filter.sources, sourceID)
			filter.mutex.Unlock()
		})
	}, true
}

func (filter *Filter) recordDenied(address netip.Addr, ingress string) {
	filter.deniedSinceLog.Add(1)
	now := time.Now().UnixNano()
	previous := filter.lastDenyLog.Load()
	if previous != 0 && time.Duration(now-previous) < denyLogInterval {
		return
	}
	if !filter.lastDenyLog.CompareAndSwap(previous, now) {
		return
	}
	count := filter.deniedSinceLog.Swap(0)
	filter.logger.WarnWithFields(
		"source IP denied",
		nil,
		map[string]any{
			"event":          "source_ip_denied",
			"remote_address": address.String(),
			"ingress":        ingress,
			"denied_count":   count,
		},
	)
}

func (filter *Filter) watch(ctx context.Context) {
	ticker := time.NewTicker(reloadInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			filter.reload()
		}
	}
}

func (filter *Filter) reload() {
	current := filter.snapshot.Load()
	snapshot, err := loadSnapshot(filter.path, current)
	if err != nil {
		filter.logReloadError(err)
		return
	}
	if current == snapshot {
		filter.clearReloadError()
		return
	}

	var closeConnections []func()
	filter.mutex.Lock()
	filter.snapshot.Store(snapshot)
	for id, source := range filter.sources {
		if snapshot.prefixes.Contains(source.address) {
			delete(filter.sources, id)
			closeConnections = append(closeConnections, source.close)
		}
	}
	filter.lastError = ""
	filter.mutex.Unlock()

	for _, closeConnection := range closeConnections {
		closeConnection()
	}
	filter.logger.InfoWithFields("source IP deny list reloaded", map[string]any{
		"event":              "ip_deny_reload_applied",
		"rules":              snapshot.prefixes.Size(),
		"closed_connections": len(closeConnections),
	})
}

func (filter *Filter) logReloadError(err error) {
	message := err.Error()
	filter.mutex.Lock()
	if filter.lastError == message {
		filter.mutex.Unlock()
		return
	}
	filter.lastError = message
	filter.mutex.Unlock()
	filter.logger.WarnWithFields(
		"failed to reload source IP deny list; keeping previous rules",
		err,
		map[string]any{
			"event":      "ip_deny_reload_failed",
			"error_code": "invalid_deny_list",
			"file":       filter.path,
		},
	)
}

func (filter *Filter) clearReloadError() {
	filter.mutex.Lock()
	filter.lastError = ""
	filter.mutex.Unlock()
}

func loadSnapshot(path string, current *ruleSnapshot) (*ruleSnapshot, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return nil, err
	}
	if len(content) > maxFileSize {
		return nil, fmt.Errorf("deny file exceeds %d bytes", maxFileSize)
	}
	digest := sha256.Sum256(content)
	if current != nil && current.digest == digest {
		return current, nil
	}

	prefixes := &bart.Lite{}
	lineNumber := 0
	for line := range strings.SplitSeq(string(content), "\n") {
		lineNumber++
		rule := strings.TrimSpace(line)
		if rule == "" || strings.HasPrefix(rule, "#") {
			continue
		}
		prefix, err := parseRule(rule)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber, err)
		}
		if prefixes.Size() >= maxRuleCount && !prefixes.Get(prefix) {
			return nil, fmt.Errorf("deny file exceeds %d rules", maxRuleCount)
		}
		prefixes.Insert(prefix)
	}
	return &ruleSnapshot{
		prefixes: prefixes,
		digest:   digest,
	}, nil
}

func parseRule(rule string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(rule); err == nil {
		address := prefix.Addr()
		bits := prefix.Bits()
		if address.Is4In6() {
			if bits < 96 {
				return netip.Prefix{}, errors.New("IPv4-mapped CIDR has an invalid prefix length")
			}
			address = address.Unmap()
			bits -= 96
		}
		return netip.PrefixFrom(address, bits).Masked(), nil
	}
	address, err := netip.ParseAddr(rule)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, errors.New("invalid IP or CIDR")
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// ParseRemoteAddress extracts and normalizes an IP from a socket address.
func ParseRemoteAddress(address net.Addr) (netip.Addr, error) {
	if address == nil {
		return netip.Addr{}, errors.New("remote address is unavailable")
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse remote address %q: %w", address, err)
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse remote IP %q: %w", host, err)
	}
	return parsed.Unmap(), nil
}
