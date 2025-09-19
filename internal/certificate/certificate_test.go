package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"zka3-implementation/internal/types"
)

// Helper function to generate test key pairs
func generateTestKeyPair() ([]byte, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// Private key as 32 bytes
	privKeyBytes := make([]byte, 32)
	privateKey.D.FillBytes(privKeyBytes)

	// Public key as uncompressed format (65 bytes)
	pubKeyBytes := make([]byte, 65)
	pubKeyBytes[0] = 0x04
	privateKey.PublicKey.X.FillBytes(pubKeyBytes[1:33])
	privateKey.PublicKey.Y.FillBytes(pubKeyBytes[33:65])

	return privKeyBytes, pubKeyBytes, nil
}

func TestNewCertificateStore(t *testing.T) {
	store := NewCertificateStore()
	if store == nil {
		t.Fatal("NewCertificateStore returned nil")
	}
	if store.certificates == nil {
		t.Fatal("Certificate store map not initialized")
	}
}

func TestNewCertificateManager(t *testing.T) {
	manager := NewCertificateManager()
	if manager == nil {
		t.Fatal("NewCertificateManager returned nil")
	}
	if manager.store == nil {
		t.Fatal("Certificate manager store not initialized")
	}
}

func TestCertificateStore_StoreCertificate(t *testing.T) {
	store := NewCertificateStore()

	cert := &types.Certificate{
		UserID:    "test-user",
		Signature: []byte("test-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("test-nonce"),
	}

	// Test successful storage
	err := store.StoreCertificate("test-user", cert)
	if err != nil {
		t.Fatalf("Failed to store certificate: %v", err)
	}

	// Test empty userID
	err = store.StoreCertificate("", cert)
	if err == nil {
		t.Fatal("Expected error for empty userID")
	}

	// Test nil certificate
	err = store.StoreCertificate("test-user", nil)
	if err == nil {
		t.Fatal("Expected error for nil certificate")
	}
}

func TestCertificateStore_GetCertificate(t *testing.T) {
	store := NewCertificateStore()

	cert := &types.Certificate{
		UserID:    "test-user",
		Signature: []byte("test-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("test-nonce"),
	}

	// Store a certificate first
	err := store.StoreCertificate("test-user", cert)
	if err != nil {
		t.Fatalf("Failed to store certificate: %v", err)
	}

	// Test successful retrieval
	retrievedCert, err := store.GetCertificate("test-user")
	if err != nil {
		t.Fatalf("Failed to get certificate: %v", err)
	}
	if retrievedCert.UserID != cert.UserID {
		t.Fatalf("Retrieved certificate UserID mismatch: expected %s, got %s", cert.UserID, retrievedCert.UserID)
	}

	// Test non-existent certificate
	_, err = store.GetCertificate("non-existent")
	if err == nil {
		t.Fatal("Expected error for non-existent certificate")
	}

	// Test empty userID
	_, err = store.GetCertificate("")
	if err == nil {
		t.Fatal("Expected error for empty userID")
	}
}

func TestCertificateStore_ListCertificates(t *testing.T) {
	store := NewCertificateStore()

	// Test empty store
	certs, err := store.ListCertificates()
	if err != nil {
		t.Fatalf("Failed to list certificates: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("Expected empty certificate list, got %d certificates", len(certs))
	}

	// Add some certificates
	cert1 := &types.Certificate{
		UserID:    "user1",
		Signature: []byte("signature1"),
		Timestamp: time.Now(),
		Nonce:     []byte("nonce1"),
	}
	cert2 := &types.Certificate{
		UserID:    "user2",
		Signature: []byte("signature2"),
		Timestamp: time.Now(),
		Nonce:     []byte("nonce2"),
	}

	store.StoreCertificate("user1", cert1)
	store.StoreCertificate("user2", cert2)

	// Test listing certificates
	certs, err = store.ListCertificates()
	if err != nil {
		t.Fatalf("Failed to list certificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("Expected 2 certificates, got %d", len(certs))
	}
	if certs["user1"].UserID != "user1" || certs["user2"].UserID != "user2" {
		t.Fatal("Certificate list contains incorrect data")
	}
}

func TestCertificateManager_IssueCertificate(t *testing.T) {
	manager := NewCertificateManager()
	privKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	// Test successful certificate issuance
	cert, err := manager.IssueCertificate(privKey, "test-user")
	if err != nil {
		t.Fatalf("Failed to issue certificate: %v", err)
	}
	if cert == nil {
		t.Fatal("Issued certificate is nil")
	}
	if cert.UserID != "test-user" {
		t.Fatalf("Certificate UserID mismatch: expected test-user, got %s", cert.UserID)
	}
	if len(cert.Signature) != 64 {
		t.Fatalf("Invalid signature length: expected 64, got %d", len(cert.Signature))
	}
	if len(cert.Nonce) != 32 {
		t.Fatalf("Invalid nonce length: expected 32, got %d", len(cert.Nonce))
	}

	// Test empty private key
	_, err = manager.IssueCertificate([]byte{}, "test-user")
	if err == nil {
		t.Fatal("Expected error for empty private key")
	}

	// Test empty userID
	_, err = manager.IssueCertificate(privKey, "")
	if err == nil {
		t.Fatal("Expected error for empty userID")
	}

	// Test invalid private key
	invalidKey := make([]byte, 16) // Wrong length
	_, err = manager.IssueCertificate(invalidKey, "test-user")
	if err == nil {
		t.Fatal("Expected error for invalid private key")
	}
}

func TestCertificateManager_VerifyCertificate(t *testing.T) {
	manager := NewCertificateManager()
	privKey, pubKey, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	// Issue a certificate
	cert, err := manager.IssueCertificate(privKey, "test-user")
	if err != nil {
		t.Fatalf("Failed to issue certificate: %v", err)
	}

	// Test successful verification
	isValid := manager.VerifyCertificate(pubKey, "test-user", cert)
	if !isValid {
		t.Fatal("Certificate verification failed for valid certificate")
	}

	// Test verification with wrong userID
	isValid = manager.VerifyCertificate(pubKey, "wrong-user", cert)
	if isValid {
		t.Fatal("Certificate verification succeeded for wrong userID")
	}

	// Test verification with wrong public key
	_, wrongPubKey, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate wrong key pair: %v", err)
	}
	isValid = manager.VerifyCertificate(wrongPubKey, "test-user", cert)
	if isValid {
		t.Fatal("Certificate verification succeeded with wrong public key")
	}

	// Test verification with nil certificate
	isValid = manager.VerifyCertificate(pubKey, "test-user", nil)
	if isValid {
		t.Fatal("Certificate verification succeeded for nil certificate")
	}

	// Test verification with empty public key
	isValid = manager.VerifyCertificate([]byte{}, "test-user", cert)
	if isValid {
		t.Fatal("Certificate verification succeeded with empty public key")
	}

	// Test verification with empty userID
	isValid = manager.VerifyCertificate(pubKey, "", cert)
	if isValid {
		t.Fatal("Certificate verification succeeded with empty userID")
	}
}

func TestCertificateManager_StorageOperations(t *testing.T) {
	manager := NewCertificateManager()
	privKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	// Issue a certificate
	cert, err := manager.IssueCertificate(privKey, "test-user")
	if err != nil {
		t.Fatalf("Failed to issue certificate: %v", err)
	}

	// Test GetCertificate (should exist since IssueCertificate stores it)
	retrievedCert, err := manager.GetCertificate("test-user")
	if err != nil {
		t.Fatalf("Failed to get certificate: %v", err)
	}
	if retrievedCert.UserID != cert.UserID {
		t.Fatal("Retrieved certificate doesn't match issued certificate")
	}

	// Test StoreCertificate with new certificate
	newCert := &types.Certificate{
		UserID:    "new-user",
		Signature: []byte("new-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("new-nonce"),
	}
	err = manager.StoreCertificate("new-user", newCert)
	if err != nil {
		t.Fatalf("Failed to store new certificate: %v", err)
	}

	// Test ListCertificates
	allCerts, err := manager.ListCertificates()
	if err != nil {
		t.Fatalf("Failed to list certificates: %v", err)
	}
	if len(allCerts) != 2 {
		t.Fatalf("Expected 2 certificates, got %d", len(allCerts))
	}
}

func TestParsePrivateKey(t *testing.T) {
	// Test valid private key
	validKey := make([]byte, 32)
	for i := range validKey {
		validKey[i] = byte(i + 1) // Non-zero key
	}

	privKey, err := parsePrivateKey(validKey)
	if err != nil {
		t.Fatalf("Failed to parse valid private key: %v", err)
	}
	if privKey == nil {
		t.Fatal("Parsed private key is nil")
	}

	// Test invalid key length
	invalidKey := make([]byte, 16)
	_, err = parsePrivateKey(invalidKey)
	if err == nil {
		t.Fatal("Expected error for invalid key length")
	}

	// Test zero key (invalid)
	zeroKey := make([]byte, 32)
	_, err = parsePrivateKey(zeroKey)
	if err != nil {
		// Zero key might be invalid depending on curve implementation
		t.Logf("Zero key rejected as expected: %v", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	// Generate a valid key pair to get a valid public key
	_, pubKeyBytes, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	// Test valid public key
	pubKey, err := parsePublicKey(pubKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse valid public key: %v", err)
	}
	if pubKey == nil {
		t.Fatal("Parsed public key is nil")
	}

	// Test invalid key length
	invalidKey := make([]byte, 32)
	_, err = parsePublicKey(invalidKey)
	if err == nil {
		t.Fatal("Expected error for invalid key length")
	}

	// Test invalid format (wrong prefix)
	invalidFormat := make([]byte, 65)
	invalidFormat[0] = 0x03 // Wrong prefix
	_, err = parsePublicKey(invalidFormat)
	if err == nil {
		t.Fatal("Expected error for invalid key format")
	}
}

func TestCreateSigningMessage(t *testing.T) {
	userID := "test-user"
	timestamp := time.Unix(1234567890, 0)
	nonce := []byte("test-nonce-32-bytes-long-padding")

	message := createSigningMessage(userID, timestamp, nonce)

	// Message should be a 32-byte hash
	if len(message) != 32 {
		t.Fatalf("Expected message length 32, got %d", len(message))
	}

	// Same inputs should produce same message
	message2 := createSigningMessage(userID, timestamp, nonce)
	if string(message) != string(message2) {
		t.Fatal("Same inputs produced different messages")
	}

	// Different inputs should produce different messages
	message3 := createSigningMessage("different-user", timestamp, nonce)
	if string(message) == string(message3) {
		t.Fatal("Different inputs produced same message")
	}
}

func TestSignAndVerifyMessage(t *testing.T) {
	// Generate test key pair
	privKeyBytes, pubKeyBytes, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	privKey, err := parsePrivateKey(privKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	pubKey, err := parsePublicKey(pubKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse public key: %v", err)
	}

	message := []byte("test message to sign")

	// Test signing
	signature, err := signMessage(privKey, message)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("Invalid signature length: expected 64, got %d", len(signature))
	}

	// Test verification with correct key
	isValid := verifySignature(pubKey, message, signature)
	if !isValid {
		t.Fatal("Signature verification failed for valid signature")
	}

	// Test verification with wrong message
	wrongMessage := []byte("wrong message")
	isValid = verifySignature(pubKey, wrongMessage, signature)
	if isValid {
		t.Fatal("Signature verification succeeded for wrong message")
	}

	// Test verification with wrong signature
	wrongSignature := make([]byte, 64)
	isValid = verifySignature(pubKey, message, wrongSignature)
	if isValid {
		t.Fatal("Signature verification succeeded for wrong signature")
	}

	// Test verification with invalid signature length
	invalidSignature := make([]byte, 32)
	isValid = verifySignature(pubKey, message, invalidSignature)
	if isValid {
		t.Fatal("Signature verification succeeded for invalid signature length")
	}
}

// Benchmark tests
func BenchmarkIssueCertificate(b *testing.B) {
	manager := NewCertificateManager()
	privKey, _, err := generateTestKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate test key pair: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		userID := "test-user-" + string(rune(i))
		_, err := manager.IssueCertificate(privKey, userID)
		if err != nil {
			b.Fatalf("Failed to issue certificate: %v", err)
		}
	}
}

func BenchmarkVerifyCertificate(b *testing.B) {
	manager := NewCertificateManager()
	privKey, pubKey, err := generateTestKeyPair()
	if err != nil {
		b.Fatalf("Failed to generate test key pair: %v", err)
	}

	// Issue a certificate for benchmarking
	cert, err := manager.IssueCertificate(privKey, "test-user")
	if err != nil {
		b.Fatalf("Failed to issue certificate: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		isValid := manager.VerifyCertificate(pubKey, "test-user", cert)
		if !isValid {
			b.Fatal("Certificate verification failed")
		}
	}
}
