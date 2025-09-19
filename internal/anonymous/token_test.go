package anonymous

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"zka3-implementation/internal/types"
)

func TestTokenGenerator_ComputeBaseID(t *testing.T) {
	tg := NewTokenGenerator()

	// Create a test certificate
	cert := &types.Certificate{
		UserID:    "test-user-123",
		Signature: []byte("test-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("test-nonce"),
	}

	baseRandom := []byte("test-random-value")

	// Test successful BaseID computation
	baseID1, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed: %v", err)
	}

	if len(baseID1) != 32 {
		t.Errorf("Expected BaseID length 32, got %d", len(baseID1))
	}

	// Test deterministic behavior - same inputs should produce same output
	baseID2, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed on second call: %v", err)
	}

	if !bytes.Equal(baseID1, baseID2) {
		t.Error("BaseID computation is not deterministic")
	}

	// Test different inputs produce different outputs
	differentRandom := []byte("different-random-value")
	baseID3, err := tg.ComputeBaseID(cert, differentRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed with different random: %v", err)
	}

	if bytes.Equal(baseID1, baseID3) {
		t.Error("Different random values should produce different BaseIDs")
	}

	// Test with different certificate
	differentCert := &types.Certificate{
		UserID:    "different-user",
		Signature: []byte("different-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("different-nonce"),
	}

	baseID4, err := tg.ComputeBaseID(differentCert, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed with different cert: %v", err)
	}

	if bytes.Equal(baseID1, baseID4) {
		t.Error("Different certificates should produce different BaseIDs")
	}
}

func TestTokenGenerator_ComputeBaseID_ErrorCases(t *testing.T) {
	tg := NewTokenGenerator()

	// Test nil certificate
	_, err := tg.ComputeBaseID(nil, []byte("random"))
	if err == nil {
		t.Error("Expected error for nil certificate")
	}

	// Test empty random
	cert := &types.Certificate{
		UserID:    "test-user",
		Signature: []byte("signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("nonce"),
	}
	_, err = tg.ComputeBaseID(cert, []byte{})
	if err == nil {
		t.Error("Expected error for empty baseRandom")
	}

	_, err = tg.ComputeBaseID(cert, nil)
	if err == nil {
		t.Error("Expected error for nil baseRandom")
	}
}

func TestTokenGenerator_GenerateAnonymousToken(t *testing.T) {
	tg := NewTokenGenerator()

	// Create test data
	cert := &types.Certificate{
		UserID:    "test-user-123",
		Signature: []byte("test-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("test-nonce"),
	}

	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	auditorPK := make([]byte, 65) // Simulate public key
	rand.Read(auditorPK)

	// Test successful token generation
	token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		t.Fatalf("GenerateAnonymousToken failed: %v", err)
	}

	if token == nil {
		t.Fatal("Token is nil")
	}

	if len(token.BaseID) != 32 {
		t.Errorf("Expected BaseID length 32, got %d", len(token.BaseID))
	}

	if len(token.AuditToken) == 0 {
		t.Error("AuditToken should not be empty")
	}

	// Test deterministic BaseID generation
	token2, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		t.Fatalf("GenerateAnonymousToken failed on second call: %v", err)
	}

	if !bytes.Equal(token.BaseID, token2.BaseID) {
		t.Error("BaseID should be deterministic for same inputs")
	}

	// Note: AuditToken may be different due to random nonce in encryption
}

func TestTokenGenerator_GenerateAnonymousToken_ErrorCases(t *testing.T) {
	tg := NewTokenGenerator()

	cert := &types.Certificate{
		UserID:    "test-user",
		Signature: []byte("signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("nonce"),
	}
	baseRandom := []byte("random")
	auditorPK := make([]byte, 65)

	// Test nil certificate
	_, err := tg.GenerateAnonymousToken(nil, baseRandom, auditorPK)
	if err == nil {
		t.Error("Expected error for nil certificate")
	}

	// Test empty baseRandom
	_, err = tg.GenerateAnonymousToken(cert, []byte{}, auditorPK)
	if err == nil {
		t.Error("Expected error for empty baseRandom")
	}

	// Test empty auditorPK
	_, err = tg.GenerateAnonymousToken(cert, baseRandom, []byte{})
	if err == nil {
		t.Error("Expected error for empty auditorPK")
	}
}

func TestTokenGenerator_EncryptDecryptAuditToken(t *testing.T) {
	tg := NewTokenGenerator()

	// Create test certificate
	cert := &types.Certificate{
		UserID:    "test-user-123",
		Signature: []byte("test-signature-data"),
		Timestamp: time.Now(),
		Nonce:     []byte("test-nonce-data"),
	}

	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	// Generate matching auditor key pair (simplified - same key for encrypt/decrypt)
	auditorKey := make([]byte, 32)
	rand.Read(auditorKey)

	// Pad to simulate public key format
	auditorPK := make([]byte, 65)
	copy(auditorPK, auditorKey)

	auditorSK := make([]byte, 32)
	copy(auditorSK, auditorKey)

	// Generate anonymous token
	token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		t.Fatalf("GenerateAnonymousToken failed: %v", err)
	}

	// Decrypt the audit token
	decryptedCert, decryptedBaseID, err := tg.DecryptAuditToken(auditorSK, token.AuditToken)
	if err != nil {
		t.Fatalf("DecryptAuditToken failed: %v", err)
	}

	// Verify decrypted certificate matches original
	if decryptedCert.UserID != cert.UserID {
		t.Errorf("UserID mismatch: expected %s, got %s", cert.UserID, decryptedCert.UserID)
	}

	if !bytes.Equal(decryptedCert.Signature, cert.Signature) {
		t.Error("Signature mismatch after decryption")
	}

	if !bytes.Equal(decryptedCert.Nonce, cert.Nonce) {
		t.Error("Nonce mismatch after decryption")
	}

	if decryptedCert.Timestamp.Unix() != cert.Timestamp.Unix() {
		t.Error("Timestamp mismatch after decryption")
	}

	// Verify decrypted BaseID matches token BaseID
	if !bytes.Equal(decryptedBaseID, token.BaseID) {
		t.Error("BaseID mismatch after decryption")
	}
}

func TestTokenGenerator_DecryptAuditToken_ErrorCases(t *testing.T) {
	tg := NewTokenGenerator()

	auditorSK := make([]byte, 32)
	rand.Read(auditorSK)

	// Test short private key
	_, _, err := tg.DecryptAuditToken([]byte("short"), []byte("token"))
	if err == nil {
		t.Error("Expected error for short private key")
	}

	// Test empty audit token
	_, _, err = tg.DecryptAuditToken(auditorSK, []byte{})
	if err == nil {
		t.Error("Expected error for empty audit token")
	}

	// Test invalid audit token
	_, _, err = tg.DecryptAuditToken(auditorSK, []byte("invalid-token"))
	if err == nil {
		t.Error("Expected error for invalid audit token")
	}
}

func TestTokenGenerator_SerializeDeserializeCertificate(t *testing.T) {
	tg := NewTokenGenerator()

	// Create test certificate
	originalCert := &types.Certificate{
		UserID:    "test-user-with-special-chars-@#$%",
		Signature: []byte("complex-signature-data-with-binary-\x00\x01\x02"),
		Timestamp: time.Unix(1640995200, 0), // Fixed timestamp for testing
		Nonce:     []byte("nonce-with-binary-\xff\xfe\xfd"),
	}

	// Serialize
	serialized, err := tg.serializeCertificate(originalCert)
	if err != nil {
		t.Fatalf("serializeCertificate failed: %v", err)
	}

	// Deserialize
	deserializedCert, err := tg.deserializeCertificate(serialized)
	if err != nil {
		t.Fatalf("deserializeCertificate failed: %v", err)
	}

	// Verify all fields match
	if deserializedCert.UserID != originalCert.UserID {
		t.Errorf("UserID mismatch: expected %s, got %s", originalCert.UserID, deserializedCert.UserID)
	}

	if !bytes.Equal(deserializedCert.Signature, originalCert.Signature) {
		t.Error("Signature mismatch after serialization/deserialization")
	}

	if !bytes.Equal(deserializedCert.Nonce, originalCert.Nonce) {
		t.Error("Nonce mismatch after serialization/deserialization")
	}

	if deserializedCert.Timestamp.Unix() != originalCert.Timestamp.Unix() {
		t.Errorf("Timestamp mismatch: expected %d, got %d",
			originalCert.Timestamp.Unix(), deserializedCert.Timestamp.Unix())
	}
}

func TestTokenGenerator_DeterministicBehavior(t *testing.T) {
	tg := NewTokenGenerator()

	// Create identical test data
	cert1 := &types.Certificate{
		UserID:    "deterministic-test-user",
		Signature: []byte("deterministic-signature"),
		Timestamp: time.Unix(1640995200, 0), // Fixed timestamp
		Nonce:     []byte("deterministic-nonce"),
	}

	cert2 := &types.Certificate{
		UserID:    "deterministic-test-user",
		Signature: []byte("deterministic-signature"),
		Timestamp: time.Unix(1640995200, 0), // Same fixed timestamp
		Nonce:     []byte("deterministic-nonce"),
	}

	baseRandom := []byte("deterministic-random-value")

	// Compute BaseID multiple times
	baseID1, err := tg.ComputeBaseID(cert1, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed: %v", err)
	}

	baseID2, err := tg.ComputeBaseID(cert2, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed: %v", err)
	}

	baseID3, err := tg.ComputeBaseID(cert1, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed: %v", err)
	}

	// All BaseIDs should be identical (requirement 3.4)
	if !bytes.Equal(baseID1, baseID2) {
		t.Error("BaseID computation is not deterministic for identical certificates")
	}

	if !bytes.Equal(baseID1, baseID3) {
		t.Error("BaseID computation is not deterministic across multiple calls")
	}

	t.Logf("Deterministic BaseID: %x", baseID1)
}

func TestTokenGenerator_CrossChainConsistency(t *testing.T) {
	tg := NewTokenGenerator()

	// Simulate the same user certificate on different chains
	cert := &types.Certificate{
		UserID:    "cross-chain-user",
		Signature: []byte("cross-chain-signature"),
		Timestamp: time.Unix(1640995200, 0),
		Nonce:     []byte("cross-chain-nonce"),
	}

	// Same base random value should be used across chains
	baseRandom := []byte("cross-chain-random-seed")

	// Generate BaseID for "chain 1"
	baseID_chain1, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed for chain 1: %v", err)
	}

	// Generate BaseID for "chain 2" (same inputs)
	baseID_chain2, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		t.Fatalf("ComputeBaseID failed for chain 2: %v", err)
	}

	// BaseIDs should be identical across chains
	if !bytes.Equal(baseID_chain1, baseID_chain2) {
		t.Error("BaseID is not consistent across chains")
	}

	t.Logf("Cross-chain BaseID: %x", baseID_chain1)
}

// Benchmark tests for performance
func BenchmarkComputeBaseID(b *testing.B) {
	tg := NewTokenGenerator()
	cert := &types.Certificate{
		UserID:    "benchmark-user",
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, 32),
	}
	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := tg.ComputeBaseID(cert, baseRandom)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateAnonymousToken(b *testing.B) {
	tg := NewTokenGenerator()
	cert := &types.Certificate{
		UserID:    "benchmark-user",
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, 32),
	}
	baseRandom := make([]byte, 32)
	auditorPK := make([]byte, 65)
	rand.Read(baseRandom)
	rand.Read(auditorPK)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
		if err != nil {
			b.Fatal(err)
		}
	}
}
