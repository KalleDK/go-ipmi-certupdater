package certupdater

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// generateSelfSignedCert creates a temporary self-signed certificate and
// returns the PEM-encoded certificate bytes along with the parsed
// x509.Certificate.
func generateSelfSignedCert(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	return pemBytes, cert
}

// writeTempFile writes data to a temporary file and returns its path.
func writeTempFile(t *testing.T, data []byte) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "certupdater-test-*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close temp file: %v", err)
	}
	return f.Name()
}

// ---- LoadCertificate -------------------------------------------------------

func TestLoadCertificate_OK(t *testing.T) {
	pemBytes, want := generateSelfSignedCert(t)
	path := writeTempFile(t, pemBytes)

	got, err := LoadCertificate(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Equal(want) {
		t.Error("loaded certificate does not match the original")
	}
}

func TestLoadCertificate_FileNotFound(t *testing.T) {
	_, err := LoadCertificate(filepath.Join(t.TempDir(), "nonexistent.pem"))
	if err == nil {
		t.Fatal("expected an error for missing file, got nil")
	}
}

func TestLoadCertificate_NotPEM(t *testing.T) {
	path := writeTempFile(t, []byte("this is not a PEM file"))

	_, err := LoadCertificate(path)
	if err == nil {
		t.Fatal("expected an error for non-PEM data, got nil")
	}
}

func TestLoadCertificate_InvalidDER(t *testing.T) {
	// Valid PEM wrapper, but the DER payload is garbage.
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")})
	path := writeTempFile(t, bad)

	_, err := LoadCertificate(path)
	if err == nil {
		t.Fatal("expected an error for invalid DER data, got nil")
	}
}

// ---- SSLCertInfo.UnmarshalJSON ---------------------------------------------

func TestSSLCertInfoUnmarshalJSON_OK(t *testing.T) {
	// Note: "VaildFrom" is the misspelled field name used by the actual BMC API.
	raw := `{"VaildFrom":"Jan  2 15:04:05 2006 UTC","GoodTHRU":"Jan  3 15:04:05 2006 UTC"}`

	var info SSLCertInfo
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	wantFrom := time.Date(2006, 1, 2, 15, 4, 5, 0, time.UTC)
	wantThru := time.Date(2006, 1, 3, 15, 4, 5, 0, time.UTC)

	if !info.ValidFrom.Equal(wantFrom) {
		t.Errorf("ValidFrom: got %v, want %v", info.ValidFrom, wantFrom)
	}
	if !info.ExpireAt.Equal(wantThru) {
		t.Errorf("ExpireAt: got %v, want %v", info.ExpireAt, wantThru)
	}
}

func TestSSLCertInfoUnmarshalJSON_BadValidFrom(t *testing.T) {
	// Note: "VaildFrom" is the misspelled field name used by the actual BMC API.
	raw := `{"VaildFrom":"not-a-date","GoodTHRU":"Jan  3 15:04:05 2006 UTC"}`
	var info SSLCertInfo
	if err := json.Unmarshal([]byte(raw), &info); err == nil {
		t.Fatal("expected error for bad ValidFrom, got nil")
	}
}

func TestSSLCertInfoUnmarshalJSON_BadGoodTHRU(t *testing.T) {
	// Note: "VaildFrom" is the misspelled field name used by the actual BMC API.
	raw := `{"VaildFrom":"Jan  2 15:04:05 2006 UTC","GoodTHRU":"not-a-date"}`
	var info SSLCertInfo
	if err := json.Unmarshal([]byte(raw), &info); err == nil {
		t.Fatal("expected error for bad GoodTHRU, got nil")
	}
}

// ---- SessionList.UnmarshalJSON ---------------------------------------------

func TestSessionListUnmarshalJSON_OK(t *testing.T) {
	raw := `{"Members":[{"@odata.id":"/redfish/v1/SessionService/Sessions/1"},{"@odata.id":"/redfish/v1/SessionService/Sessions/42"}]}`

	var sl SessionList
	if err := json.Unmarshal([]byte(raw), &sl); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(sl.Members) != 2 {
		t.Fatalf("expected 2 members, got %d", len(sl.Members))
	}
	if sl.Members[0] != 1 || sl.Members[1] != 42 {
		t.Errorf("unexpected member IDs: %v", sl.Members)
	}
}

func TestSessionListUnmarshalJSON_Empty(t *testing.T) {
	raw := `{"Members":[]}`
	var sl SessionList
	if err := json.Unmarshal([]byte(raw), &sl); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sl.Members) != 0 {
		t.Errorf("expected empty members, got %v", sl.Members)
	}
}

func TestSessionListUnmarshalJSON_BadID(t *testing.T) {
	raw := `{"Members":[{"@odata.id":"/redfish/v1/SessionService/Sessions/notanumber"}]}`
	var sl SessionList
	if err := json.Unmarshal([]byte(raw), &sl); err == nil {
		t.Fatal("expected error for non-numeric session ID, got nil")
	}
}

// ---- Session.UnmarshalJSON -------------------------------------------------

func TestSessionUnmarshalJSON_OK(t *testing.T) {
	raw := `{"Id":"7","UserName":"admin","Name":"User Session","Description":"session desc"}`

	var s Session
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if s.Id != 7 {
		t.Errorf("Id: got %d, want 7", s.Id)
	}
	if s.Username != "admin" {
		t.Errorf("Username: got %q, want %q", s.Username, "admin")
	}
	if s.Name != "User Session" {
		t.Errorf("Name: got %q", s.Name)
	}
	if s.Description != "session desc" {
		t.Errorf("Description: got %q", s.Description)
	}
}

func TestSessionUnmarshalJSON_BadID(t *testing.T) {
	raw := `{"Id":"notanumber","UserName":"admin","Name":"x","Description":"y"}`
	var s Session
	if err := json.Unmarshal([]byte(raw), &s); err == nil {
		t.Fatal("expected error for non-numeric Id, got nil")
	}
}

// ---- LoadConfig ------------------------------------------------------------

func TestLoadConfig_OK(t *testing.T) {
	yaml := []byte("host: bmc.local\nusername: root\npassword: hunter2\nallow_insecure: true\n")
	path := writeTempFile(t, yaml)

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Host != "bmc.local" {
		t.Errorf("Host: got %q", cfg.Host)
	}
	if cfg.Username != "root" {
		t.Errorf("Username: got %q", cfg.Username)
	}
	if cfg.Password != "hunter2" {
		t.Errorf("Password: got %q", cfg.Password)
	}
	if !cfg.AllowInsecure {
		t.Error("AllowInsecure: expected true")
	}
}

func TestLoadConfig_FileNotFound(t *testing.T) {
	_, err := LoadConfig(filepath.Join(t.TempDir(), "no-such-file.yml"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoadConfig_InvalidYAML(t *testing.T) {
	path := writeTempFile(t, []byte(": invalid: yaml: ["))
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for malformed YAML, got nil")
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	// allow_insecure omitted → should default to false
	yaml := []byte("host: bmc2.local\nusername: admin\npassword: pass\n")
	path := writeTempFile(t, yaml)

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AllowInsecure {
		t.Error("AllowInsecure: expected false when not set")
	}
}
