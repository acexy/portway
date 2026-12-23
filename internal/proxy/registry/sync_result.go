package registry

import "github.com/acexy/portway/internal/protocol"

func rejectedSyncResult(
	revision uint64,
	code ErrorCode,
	proxyName string,
	message string,
) SyncResult {
	return SyncResult{
		Revision: revision,
		Status:   SyncStatusRejected,
		Proxies:  []protocol.ProxyResult{},
		Error: &Error{
			Code:      code,
			Message:   message,
			ProxyName: proxyName,
			Retryable: code == ErrorSessionInactive,
		},
	}
}
