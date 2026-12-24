package protocol

import (
	"bytes"
	"testing"

	"github.com/acexy/golang-toolkit/util/json"
)

func TestConfigurationAndForwardErrorsUseOwnedFields(t *testing.T) {
	configurationPayload, err := json.ToBytesError(ConfigurationError{
		Code:         ConfigurationErrorForwardTypeNotAllowed,
		ResourceKind: ConfigurationResourceForward,
		ResourceName: "database",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(configurationPayload, []byte(`"resource_name":"database"`)) ||
		bytes.Contains(configurationPayload, []byte("proxy_name")) {
		t.Fatalf("configuration error payload = %s", configurationPayload)
	}

	forwardPayload, err := json.ToBytesError(ForwardLinkOffer{
		Name: "database", Error: &ForwardError{Code: ForwardErrorBindingInvalid},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(forwardPayload, []byte(`"name":"database"`)) ||
		!bytes.Contains(forwardPayload, []byte(`"error":{"code":"forward_binding_invalid"}`)) {
		t.Fatalf("Forward error payload = %s", forwardPayload)
	}
}
