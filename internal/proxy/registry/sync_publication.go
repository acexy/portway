package registry

// SyncCoordinated prepares resources before invoking a companion's publication
// barrier. The companion must call publish synchronously, at most once, and
// must not perform I/O or cleanup. Resource retirement follows both publications.
func (manager *Registry) SyncCoordinated(clientID, sessionID, requestID string, request SyncRequest, coordinate func(func() bool) bool) SyncResult {
	return manager.sync(clientID, sessionID, requestID, request, true, coordinate)
}

func coordinateCachedSync(result SyncResult, coordinate func(func() bool) bool) SyncResult {
	if coordinate != nil && !coordinate(func() bool { return true }) {
		return rejectedSyncResult(result.Revision, ErrorSessionInactive, "", "companion generation changed during registration")
	}
	return result
}

func (manager *Registry) commitSync(preparation syncCommitPreparation, coordinate func(func() bool) bool) SyncResult {
	var result SyncResult
	var retire func()
	manager.registrationMutex.Lock()
	publish := func() bool {
		result, retire = manager.publishSync(preparation)
		return result.Status == SyncStatusApplied
	}
	if coordinate == nil {
		publish()
	} else if !coordinate(publish) && result.Status != SyncStatusRejected {
		result = rejectedSyncResult(preparation.request.Revision, ErrorSessionInactive, "", "companion generation changed during registration")
	}
	if retire != nil {
		// Start ownership tasks before removal can close and join them.
		for port, endpoint := range preparation.resources.newEndpoints {
			endpoint.Start(func() { manager.retireFailedTCPEndpoint(port, endpoint) })
		}
		for port, endpoint := range preparation.resources.newUDPEndpoints {
			endpoint.Start(func() { manager.retireFailedUDPEndpoint(port, endpoint) })
		}
		preparation.resources.release()
	}
	manager.registrationMutex.Unlock()
	if retire != nil {
		retire()
	} else {
		preparation.resources.rollback()
	}
	return result
}
