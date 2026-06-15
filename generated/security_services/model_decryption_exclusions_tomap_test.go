package security_services

import (
	"testing"
)

func strPtr(s string) *string { return &s }

func TestDecryptionExclusionsToMap_IdNotSerialized(t *testing.T) {
	obj := DecryptionExclusions{
		Id:   strPtr("some-existing-uuid"),
		Name: "test-exclusion",
	}

	m, err := obj.ToMap()
	if err != nil {
		t.Fatalf("ToMap() returned error: %v", err)
	}

	if _, ok := m["id"]; ok {
		t.Errorf("ToMap() included readOnly 'id' in output; expected it to be omitted")
	}

	if m["name"] != "test-exclusion" {
		t.Errorf("ToMap() name = %v, want test-exclusion", m["name"])
	}
}

func TestDecryptionExclusionsToMap_NilIdNotSerialized(t *testing.T) {
	obj := DecryptionExclusions{
		Name: "test-exclusion",
	}

	m, err := obj.ToMap()
	if err != nil {
		t.Fatalf("ToMap() returned error: %v", err)
	}

	if _, ok := m["id"]; ok {
		t.Errorf("ToMap() included 'id' when Id is nil")
	}
}
