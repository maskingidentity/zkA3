package anonymous

import (
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"zka3-implementation/internal/types"
)

// ExampleTokenGenerator_GenerateAnonymousToken demonstrates the complete workflow
// of generating anonymous tokens for cross-chain identity
func ExampleTokenGenerator_GenerateAnonymousToken() {
	// Create a token generator
	tg := NewTokenGenerator()

	// Create a sample certificate (normally issued by certificate manager)
	cert := &types.Certificate{
		UserID:    "alice@example.com",
		Signature: []byte("publisher-signature-for-alice"),
		Timestamp: time.Unix(1640995200, 0), // Fixed timestamp for deterministic example
		Nonce:     []byte("unique-certificate-nonce"),
	}

	// Generate base random value for cross-chain consistency
	// This should be the same across all chains for the same user
	baseRandom := []byte("fixed-random-for-example-test-32")

	// Auditor's public key (normally from key management)
	auditorPK := make([]byte, 65)
	// Use fixed key for deterministic example
	copy(auditorPK, []byte("fixed-auditor-public-key-for-example-test-deterministic-output"))

	// Generate anonymous token
	token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		log.Fatalf("Failed to generate anonymous token: %v", err)
	}

	fmt.Printf("Anonymous Token Generated:\n")
	fmt.Printf("BaseID Length: %d bytes\n", len(token.BaseID))
	fmt.Printf("AuditToken Length: %d+ bytes\n", len(token.AuditToken)) // Variable due to encryption
	fmt.Printf("BaseID (hex): %x...\n", token.BaseID[:4])               // Show first 4 bytes

	// Demonstrate deterministic behavior
	token2, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		log.Fatalf("Failed to generate second token: %v", err)
	}

	fmt.Printf("Deterministic BaseID: %t\n", string(token.BaseID) == string(token2.BaseID))

	// Output:
	// Anonymous Token Generated:
	// BaseID Length: 32 bytes
	// AuditToken Length: 150+ bytes
	// BaseID (hex): cdc00026...
	// Deterministic BaseID: true
}

// ExampleTokenGenerator_ComputeBaseID demonstrates BaseID computation
func ExampleTokenGenerator_ComputeBaseID() {
	tg := NewTokenGenerator()

	// Create certificate
	cert := &types.Certificate{
		UserID:    "bob@example.com",
		Signature: []byte("signature-data"),
		Timestamp: time.Unix(1640995200, 0), // Fixed for reproducible example
		Nonce:     []byte("certificate-nonce"),
	}

	// Base random value
	baseRandom := []byte("cross-chain-seed-value")

	// Compute BaseID
	baseID, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		log.Fatalf("Failed to compute BaseID: %v", err)
	}

	fmt.Printf("BaseID computed successfully\n")
	fmt.Printf("Length: %d bytes\n", len(baseID))
	fmt.Printf("First 4 bytes (hex): %x\n", baseID[:4])

	// Demonstrate cross-chain consistency
	baseID2, _ := tg.ComputeBaseID(cert, baseRandom)
	fmt.Printf("Cross-chain consistent: %t\n", string(baseID) == string(baseID2))

	// Output:
	// BaseID computed successfully
	// Length: 32 bytes
	// First 4 bytes (hex): db280db7
	// Cross-chain consistent: true
}

// ExampleTokenGenerator_DecryptAuditToken demonstrates audit functionality
func ExampleTokenGenerator_DecryptAuditToken() {
	tg := NewTokenGenerator()

	// Setup test data
	cert := &types.Certificate{
		UserID:    "charlie@example.com",
		Signature: []byte("charlie-signature"),
		Timestamp: time.Now(),
		Nonce:     []byte("charlie-nonce"),
	}

	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	// Simulate matching auditor keys (simplified)
	auditorKey := make([]byte, 32)
	rand.Read(auditorKey)

	auditorPK := make([]byte, 65)
	copy(auditorPK, auditorKey)

	auditorSK := make([]byte, 32)
	copy(auditorSK, auditorKey)

	// Generate token
	token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)
	if err != nil {
		log.Fatalf("Failed to generate token: %v", err)
	}

	// Auditor decrypts the token
	decryptedCert, decryptedBaseID, err := tg.DecryptAuditToken(auditorSK, token.AuditToken)
	if err != nil {
		log.Fatalf("Failed to decrypt audit token: %v", err)
	}

	fmt.Printf("Audit Token Decrypted Successfully\n")
	fmt.Printf("Original UserID: %s\n", cert.UserID)
	fmt.Printf("Decrypted UserID: %s\n", decryptedCert.UserID)
	fmt.Printf("UserID Match: %t\n", cert.UserID == decryptedCert.UserID)
	fmt.Printf("BaseID Match: %t\n", string(token.BaseID) == string(decryptedBaseID))

	// Output:
	// Audit Token Decrypted Successfully
	// Original UserID: charlie@example.com
	// Decrypted UserID: charlie@example.com
	// UserID Match: true
	// BaseID Match: true
}
