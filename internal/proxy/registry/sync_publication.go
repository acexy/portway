package registry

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
