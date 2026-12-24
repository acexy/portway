package authentication

import "testing"

func TestSnapshotResolvesUniqueTokenContext(t *testing.T) {
	token := "governed-token-with-at-least-32-random-bytes"
	snapshot, err := NewSnapshot([]Record{{
		Context: Context{Mode: ModeGoverned, ClientID: "customer-a"},
		Token:   token,
	}})
	if err != nil {
		t.Fatal(err)
	}
	selector := Selector(token)
	record, exists := snapshot.Resolve(selector[:])
	if !exists {
		t.Fatal("authentication record was not resolved")
	}
	if record.Context.Mode != ModeGoverned || record.Context.ClientID != "customer-a" {
		t.Fatal("unexpected authentication context")
	}
	if !snapshot.AuthorizesClient(record.Context, "customer-a") || snapshot.AuthorizesClient(record.Context, "customer-b") {
		t.Fatal("dedicated credential did not bind its exact client ID")
	}
}

func TestSnapshotRejectsDuplicateCredentialsOrClientIDs(t *testing.T) {
	token := "duplicate-token-with-at-least-32-random-bytes"
	first := Record{Context: Context{Mode: ModeGoverned, ClientID: "a"}, Token: token}
	for _, conflicting := range []Record{
		{Context: Context{Mode: ModeManaged, ClientID: "b"}, Token: token},
		{Context: Context{Mode: ModeManaged, ClientID: "a"}, Token: token + "-other"},
	} {
		if _, err := NewSnapshot([]Record{first, conflicting}); err == nil {
			t.Fatal("ambiguous identity was accepted")
		}
	}
}

func TestUnknownSelectorHasNoIdentityOrSharedKey(t *testing.T) {
	snapshot, err := NewSnapshot(nil)
	if err != nil {
		t.Fatal(err)
	}
	selector := Selector("unregistered")
	store := NewStore(snapshot)
	record, exists := store.ResolveForHandshake(selector[:])
	if exists || record.Context != (Context{}) || store.IsCurrent(record.Context) {
		t.Fatal("unknown selector acquired an authentication context")
	}
	other, _ := NewStore(snapshot).ResolveForHandshake(selector[:])
	if record.Token == "" || record.Token == other.Token {
		t.Fatal("missing or shared substitute key")
	}
}

func TestStorePreservesAndRotatesPerRecordGeneration(t *testing.T) {
	token := "governed-token-with-at-least-32-random-bytes"
	initial, err := NewSnapshot([]Record{{
		Context: Context{Mode: ModeGoverned, ClientID: "customer-a"},
		Token:   token,
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(initial)
	selector := Selector(token)
	first, exists := store.Resolve(selector[:])
	if !exists || first.Context.Generation == 0 {
		t.Fatal("initial record generation was not assigned")
	}

	store.ReplaceRevoking(initial, nil)
	second, _ := store.Resolve(selector[:])
	if second.Context.Generation != first.Context.Generation {
		t.Fatal("unchanged record generation was rotated")
	}

	store.ReplaceRevoking(initial, []Context{first.Context})
	third, _ := store.Resolve(selector[:])
	if third.Context.Generation == first.Context.Generation {
		t.Fatal("revoked record generation was not rotated")
	}
	if store.IsCurrent(first.Context) || store.Load().AuthorizesClient(first.Context, "customer-a") {
		t.Fatal("revoked authentication context remained current")
	}
	if !store.IsCurrent(third.Context) {
		t.Fatal("replacement authentication context is not current")
	}
}
