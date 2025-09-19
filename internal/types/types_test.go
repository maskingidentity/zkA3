package types

import (
	"testing"
	"time"
)

func TestSystemParamsValidation(t *testing.T) {
	// Test valid system parameters
	validParams := &SystemParams{
		CRS: make([]byte, 64),
		PublicParams: &PublicParams{
			SecurityLevel: 128,
			CurveType:     "BN254",
		},
	}

	if err := ValidateSystemParams(validParams); err != nil {
		t.Errorf("Expected valid params to pass validation, got error: %v", err)
	}

	// Test nil parameters
	if err := ValidateSystemParams(nil); err == nil {
		t.Error("Expected nil params to fail validation")
	}

	// Test empty CRS
	invalidParams := &SystemParams{
		CRS: []byte{},
		PublicParams: &PublicParams{
			SecurityLevel: 128,
			CurveType:     "BN254",
		},
	}

	if err := ValidateSystemParams(invalidParams); err == nil {
		t.Error("Expected empty CRS to fail validation")
	}
}

func TestKeyPairValidation(t *testing.T) {
	// Test valid key pair
	validKeyPair := &KeyPair{
		PublicKey:  make([]byte, PublicKeySize),
		PrivateKey: make([]byte, PrivateKeySize),
	}

	if err := ValidateKeyPair(validKeyPair); err != nil {
		t.Errorf("Expected valid key pair to pass validation, got error: %v", err)
	}

	// Test nil key pair
	if err := ValidateKeyPair(nil); err == nil {
		t.Error("Expected nil key pair to fail validation")
	}

	// Test invalid key sizes
	invalidKeyPair := &KeyPair{
		PublicKey:  make([]byte, 10), // Wrong size
		PrivateKey: make([]byte, PrivateKeySize),
	}

	if err := ValidateKeyPair(invalidKeyPair); err == nil {
		t.Error("Expected invalid key size to fail validation")
	}
}

func TestCertificateValidation(t *testing.T) {
	// Test valid certificate
	validCert := &Certificate{
		UserID:    "user123",
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, NonceSize),
	}

	if err := ValidateCertificate(validCert); err != nil {
		t.Errorf("Expected valid certificate to pass validation, got error: %v", err)
	}

	// Test nil certificate
	if err := ValidateCertificate(nil); err == nil {
		t.Error("Expected nil certificate to fail validation")
	}

	// Test empty user ID
	invalidCert := &Certificate{
		UserID:    "",
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, NonceSize),
	}

	if err := ValidateCertificate(invalidCert); err == nil {
		t.Error("Expected empty user ID to fail validation")
	}
}

func TestAnonymousTokenValidation(t *testing.T) {
	// Test valid anonymous token
	validToken := &AnonymousToken{
		BaseID:     make([]byte, HashSize),
		AuditToken: make([]byte, 128),
	}

	if err := ValidateAnonymousToken(validToken); err != nil {
		t.Errorf("Expected valid token to pass validation, got error: %v", err)
	}

	// Test nil token
	if err := ValidateAnonymousToken(nil); err == nil {
		t.Error("Expected nil token to fail validation")
	}

	// Test invalid BaseID size
	invalidToken := &AnonymousToken{
		BaseID:     make([]byte, 10), // Wrong size
		AuditToken: make([]byte, 128),
	}

	if err := ValidateAnonymousToken(invalidToken); err == nil {
		t.Error("Expected invalid BaseID size to fail validation")
	}
}

func TestZKA3Error(t *testing.T) {
	// Test error creation
	err := NewError(ErrInvalidParams, "test details")

	if err.Code != ErrInvalidParams {
		t.Errorf("Expected error code %d, got %d", ErrInvalidParams, err.Code)
	}

	if err.Details != "test details" {
		t.Errorf("Expected details 'test details', got '%s'", err.Details)
	}

	// Test error string representation
	errStr := err.Error()
	if errStr == "" {
		t.Error("Expected non-empty error string")
	}
}

func TestDefaultConfiguration(t *testing.T) {
	config := DefaultConfiguration()

	if config.SecurityLevel != DefaultSecurityLevel {
		t.Errorf("Expected security level %d, got %d", DefaultSecurityLevel, config.SecurityLevel)
	}

	if config.CurveType != BN254 {
		t.Errorf("Expected curve type %s, got %s", BN254, config.CurveType)
	}

	if config.ProofSystem != Groth16 {
		t.Errorf("Expected proof system %s, got %s", Groth16, config.ProofSystem)
	}
}
