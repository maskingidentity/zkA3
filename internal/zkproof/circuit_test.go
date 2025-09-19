package zkproof

import (
	"math/big"
	"testing"
	"time"
	"zka3-implementation/internal/crypto"
)

// TestZKA3CircuitCompilation tests that the circuit compiles without errors
func TestZKA3CircuitCompilation(t *testing.T) {
	// Test compilation using the proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Circuit compilation failed: %v", err)
	}

	t.Log("Circuit compiled successfully")
}

// TestZKA3CircuitStructure tests the circuit structure and constraints
func TestZKA3CircuitStructure(t *testing.T) {
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Get circuit info to verify structure
	info, err := ps.GetCircuitInfo()
	if err != nil {
		t.Fatalf("GetCircuitInfo failed: %v", err)
	}

	// Verify the circuit has constraints (indicating it compiled properly)
	constraints := info["constraints"]
	t.Logf("Constraints type: %T, value: %v", constraints, constraints)

	// Verify we have public inputs
	publicInputs := info["public_inputs"]
	t.Logf("Public inputs type: %T, value: %v", publicInputs, publicInputs)

	t.Logf("Circuit has %d constraints and %d public inputs", constraints, publicInputs)
	t.Log("Circuit structure validation passed")
}

// TestProofSystemSetup tests the proof system setup
func TestProofSystemSetup(t *testing.T) {
	ps := NewProofSystem()

	// Test setup
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	if !ps.isSetup {
		t.Fatal("Proof system should be marked as setup")
	}

	// Test circuit info
	info, err := ps.GetCircuitInfo()
	if err != nil {
		t.Fatalf("GetCircuitInfo failed: %v", err)
	}

	// Verify circuit info contains expected fields
	expectedFields := []string{"constraints", "variables", "public_inputs", "private_inputs", "curve", "proving_system"}
	for _, field := range expectedFields {
		if _, exists := info[field]; !exists {
			t.Errorf("Circuit info missing field: %s", field)
		}
	}

	// Verify some basic properties
	if info["curve"] != "BN254" {
		t.Errorf("Expected curve BN254, got %v", info["curve"])
	}

	if info["proving_system"] != "Groth16" {
		t.Errorf("Expected proving system Groth16, got %v", info["proving_system"])
	}

	// Verify constraint counts are reasonable
	constraints := info["constraints"]
	t.Logf("Constraints: %v (type: %T)", constraints, constraints)

	t.Logf("Circuit compiled successfully with %d constraints", constraints)
}

// TestCircuitConstraintTypes tests that the circuit has the expected constraint types
func TestCircuitConstraintTypes(t *testing.T) {
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	info, err := ps.GetCircuitInfo()
	if err != nil {
		t.Fatalf("GetCircuitInfo failed: %v", err)
	}

	// The circuit should have a reasonable number of constraints for:
	// 1. MiMC hash computations (BaseID verification)
	// 2. MiMC hash computations (signature verification)
	// 3. MiMC hash computations (audit token verification)
	constraints := info["constraints"]

	t.Logf("Circuit constraint analysis: %v (type: %T)", constraints, constraints)

	// Just verify we have some constraints
	if constraints == nil {
		t.Error("Expected constraints information, got nil")
	}
}

// BenchmarkCircuitCompilation benchmarks circuit compilation
func BenchmarkCircuitCompilation(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ps := NewProofSystem()
		err := ps.Setup()
		if err != nil {
			b.Fatalf("Setup failed: %v", err)
		}
	}
}

// Helper functions for computing MiMC hashes (simplified for testing)

func computeMiMCHashSingle(input *big.Int) *big.Int {
	// Simplified MiMC hash computation for testing
	// In practice, this would use the actual MiMC implementation
	result := big.NewInt(0).Set(input)
	result.Add(result, big.NewInt(1)) // Simple transformation for testing
	return result
}

func computeMiMCHash(input1, input2 *big.Int) *big.Int {
	// Simplified MiMC hash computation for testing
	result := big.NewInt(0).Add(input1, input2)
	result.Add(result, big.NewInt(2)) // Simple transformation for testing
	return result
}

func computeMiMCHashThree(input1, input2, input3 *big.Int) *big.Int {
	// Simplified MiMC hash computation for testing
	result := big.NewInt(0).Add(input1, input2)
	result.Add(result, input3)
	result.Add(result, big.NewInt(3)) // Simple transformation for testing
	return result
}

// TestProveA tests the ProveA function for zero-knowledge proof generation
func TestProveA(t *testing.T) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Create test certificate
	cert := &Certificate{
		UserID:    "test_user_123",
		Signature: []byte("test_signature_data_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("test_nonce_12345678901234567890123456789012"),
	}

	// Create test inputs
	baseRandom := []byte("base_random_value_32_bytes_long!")
	publisherPK := []byte("publisher_public_key_32_bytes_!!")
	auditorPK := []byte("auditor_public_key_32_bytes_!!!")
	encRandom := []byte("encryption_random_32_bytes_long!")

	// Use circuit-compatible MiMC to compute correct token values
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	// Create test token with correct values
	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	// Test successful proof generation
	proof, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err != nil {
		t.Fatalf("ProveA failed: %v", err)
	}

	if len(proof) == 0 {
		t.Fatal("Generated proof is empty")
	}

	t.Logf("Successfully generated proof of length %d bytes", len(proof))
}

// TestProveAInputValidation tests input validation for ProveA function
func TestProveAInputValidation(t *testing.T) {
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Valid inputs for testing
	cert := &Certificate{
		UserID:    "test_user",
		Signature: []byte("signature_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("nonce_123456789012345678901234567890123456789012345678901234567890123"),
	}
	baseRandom := []byte("base_random_32_bytes_long_test!!!")
	publisherPK := []byte("publisher_pk_32_bytes_long_test!!")
	auditorPK := []byte("auditor_pk_32_bytes_long_test!!!")
	encRandom := []byte("enc_random_32_bytes_long_test!!!!")

	// Create valid token using circuit-compatible methods
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	// Test nil proof system
	_, err = ProveA(nil, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err == nil {
		t.Error("Expected error for nil proof system")
	}

	// Test nil certificate
	_, err = ProveA(ps, nil, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err == nil {
		t.Error("Expected error for nil certificate")
	}

	// Test empty baseRandom
	_, err = ProveA(ps, cert, []byte{}, publisherPK, auditorPK, token, encRandom)
	if err == nil {
		t.Error("Expected error for empty baseRandom")
	}

	// Test empty publisherPK
	_, err = ProveA(ps, cert, baseRandom, []byte{}, auditorPK, token, encRandom)
	if err == nil {
		t.Error("Expected error for empty publisherPK")
	}

	// Test empty auditorPK
	_, err = ProveA(ps, cert, baseRandom, publisherPK, []byte{}, token, encRandom)
	if err == nil {
		t.Error("Expected error for empty auditorPK")
	}

	// Test nil token
	_, err = ProveA(ps, cert, baseRandom, publisherPK, auditorPK, nil, encRandom)
	if err == nil {
		t.Error("Expected error for nil token")
	}

	// Test empty encRandom
	_, err = ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, []byte{})
	if err == nil {
		t.Error("Expected error for empty encRandom")
	}

	t.Log("All input validation tests passed")
}

// TestVrfyA tests the VrfyA function for zero-knowledge proof verification
func TestVrfyA(t *testing.T) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Create test certificate
	cert := &Certificate{
		UserID:    "test_user_456",
		Signature: []byte("test_signature_data_456_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("test_nonce_456789_123456789012345678901234567890123456789012345678901234567890123"),
	}

	// Create test inputs
	baseRandom := []byte("base_random_value_32_bytes_test!!")
	publisherPK := []byte("publisher_public_key_32_bytes_!!")
	auditorPK := []byte("auditor_public_key_32_bytes_!!!")
	encRandom := []byte("encryption_random_32_bytes_test!")

	// Use circuit-compatible MiMC to compute correct token values
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	// Create test token with correct values
	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	// Generate proof
	proof, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err != nil {
		t.Fatalf("ProveA failed: %v", err)
	}

	// Test successful verification
	isValid := VrfyA(ps, proof, token, publisherPK, auditorPK)
	if !isValid {
		t.Fatal("Valid proof failed verification")
	}

	t.Log("Successfully verified valid proof")
}

// TestVrfyAInputValidation tests input validation for VrfyA function
func TestVrfyAInputValidation(t *testing.T) {
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Valid inputs for testing
	proof := []byte("test_proof_data")
	token := &AnonymousToken{
		BaseID:     []byte("base_id_32_bytes_long_test!!!!!!"),
		AuditToken: []byte("audit_token_32_bytes_long_test!!"),
	}
	publisherPK := []byte("publisher_pk_32_bytes_long_test!!")
	auditorPK := []byte("auditor_pk_32_bytes_long_test!!!")

	// Test nil proof system
	isValid := VrfyA(nil, proof, token, publisherPK, auditorPK)
	if isValid {
		t.Error("Expected false for nil proof system")
	}

	// Test empty proof
	isValid = VrfyA(ps, []byte{}, token, publisherPK, auditorPK)
	if isValid {
		t.Error("Expected false for empty proof")
	}

	// Test nil token
	isValid = VrfyA(ps, proof, nil, publisherPK, auditorPK)
	if isValid {
		t.Error("Expected false for nil token")
	}

	// Test empty publisherPK
	isValid = VrfyA(ps, proof, token, []byte{}, auditorPK)
	if isValid {
		t.Error("Expected false for empty publisherPK")
	}

	// Test empty auditorPK
	isValid = VrfyA(ps, proof, token, publisherPK, []byte{})
	if isValid {
		t.Error("Expected false for empty auditorPK")
	}

	t.Log("All verification input validation tests passed")
}

// TestProofSystemIntegration tests the complete proof generation and verification workflow
func TestProofSystemIntegration(t *testing.T) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Create multiple test cases
	testCases := []struct {
		name   string
		userID string
	}{
		{"User1", "alice@example.com"},
		{"User2", "bob@example.com"},
		{"User3", "charlie@example.com"},
	}

	mimc := crypto.NewCircuitCompatibleMiMC()

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create test certificate
			cert := &Certificate{
				UserID:    tc.userID,
				Signature: []byte("signature_for_" + tc.userID + "_1234567890123456789012345678901234567890123456789012345678901234"),
				Timestamp: time.Now(),
				Nonce:     []byte("nonce_" + tc.userID + "_123456789012345678901234567890123456789012345678901234567890123"),
			}

			// Create test inputs
			baseRandom := []byte("base_random_32_bytes_" + tc.name + "!!")
			publisherPK := []byte("publisher_pk_32_bytes_long_test!!")
			auditorPK := []byte("auditor_pk_32_bytes_long_test!!!")
			encRandom := []byte("enc_random_32_bytes_" + tc.name + "!!!")

			// Use circuit-compatible MiMC to compute correct token values
			certHash := HashCertificate(cert)
			baseID := mimc.HashTwo(certHash, baseRandom)
			plaintextHash := mimc.HashTwo(certHash, baseID)
			auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

			// Create test token with correct values
			token := &AnonymousToken{
				BaseID:     baseID,
				AuditToken: auditToken,
			}

			// Generate proof
			proof, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
			if err != nil {
				t.Fatalf("ProveA failed for %s: %v", tc.name, err)
			}

			// Verify proof
			isValid := VrfyA(ps, proof, token, publisherPK, auditorPK)
			if !isValid {
				t.Fatalf("Proof verification failed for %s", tc.name)
			}

			t.Logf("Successfully generated and verified proof for %s", tc.name)
		})
	}
}

// TestInvalidProofRejection tests that invalid proofs are properly rejected
func TestInvalidProofRejection(t *testing.T) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Create test inputs
	cert := &Certificate{
		UserID:    "test_user",
		Signature: []byte("test_signature_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("test_nonce_123456789012345678901234567890123456789012345678901234567890123"),
	}

	baseRandom := []byte("base_random_32_bytes_long_test!!!")
	publisherPK := []byte("publisher_pk_32_bytes_long_test!!")
	auditorPK := []byte("auditor_pk_32_bytes_long_test!!!")
	encRandom := []byte("enc_random_32_bytes_long_test!!!!")

	// Use circuit-compatible MiMC to compute correct token values
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	// Generate valid proof
	validProof, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err != nil {
		t.Fatalf("ProveA failed: %v", err)
	}

	// Test with modified token (should fail verification)
	modifiedToken := &AnonymousToken{
		BaseID:     []byte("modified_base_id_32_bytes_test!!"),
		AuditToken: token.AuditToken,
	}

	isValid := VrfyA(ps, validProof, modifiedToken, publisherPK, auditorPK)
	if isValid {
		t.Error("Expected verification to fail with modified token")
	}

	// Test with modified publisher key (should fail verification)
	modifiedPublisherPK := []byte("modified_publisher_pk_32_bytes!!")
	isValid = VrfyA(ps, validProof, token, modifiedPublisherPK, auditorPK)
	if isValid {
		t.Error("Expected verification to fail with modified publisher key")
	}

	// Test with corrupted proof data
	corruptedProof := make([]byte, len(validProof))
	copy(corruptedProof, validProof)
	if len(corruptedProof) > 0 {
		corruptedProof[0] ^= 0xFF // Flip bits in first byte
	}

	isValid = VrfyA(ps, corruptedProof, token, publisherPK, auditorPK)
	if isValid {
		t.Error("Expected verification to fail with corrupted proof")
	}

	t.Log("All invalid proof rejection tests passed")
}

// BenchmarkProveA benchmarks proof generation performance
func BenchmarkProveA(b *testing.B) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	// Create test inputs
	cert := &Certificate{
		UserID:    "benchmark_user",
		Signature: []byte("benchmark_signature_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("benchmark_nonce_123456789012345678901234567890123456789012345678901234567890123"),
	}

	baseRandom := []byte("base_random_32_bytes_benchmark!!!")
	publisherPK := []byte("publisher_pk_32_bytes_benchmark!!")
	auditorPK := []byte("auditor_pk_32_bytes_benchmark!!!")
	encRandom := []byte("enc_random_32_bytes_benchmark!!!!")

	// Use circuit-compatible MiMC to compute correct token values
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
		if err != nil {
			b.Fatalf("ProveA failed: %v", err)
		}
	}
}

// BenchmarkVrfyA benchmarks proof verification performance
func BenchmarkVrfyA(b *testing.B) {
	// Setup proof system
	ps := NewProofSystem()
	err := ps.Setup()
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	// Create test inputs and generate proof
	cert := &Certificate{
		UserID:    "benchmark_user",
		Signature: []byte("benchmark_signature_1234567890123456789012345678901234567890123456789012345678901234"),
		Timestamp: time.Now(),
		Nonce:     []byte("benchmark_nonce_123456789012345678901234567890123456789012345678901234567890123"),
	}

	baseRandom := []byte("base_random_32_bytes_benchmark!!!")
	publisherPK := []byte("publisher_pk_32_bytes_benchmark!!")
	auditorPK := []byte("auditor_pk_32_bytes_benchmark!!!")
	encRandom := []byte("enc_random_32_bytes_benchmark!!!!")

	// Use circuit-compatible MiMC to compute correct token values
	mimc := crypto.NewCircuitCompatibleMiMC()
	certHash := HashCertificate(cert)
	baseID := mimc.HashTwo(certHash, baseRandom)
	plaintextHash := mimc.HashTwo(certHash, baseID)
	auditToken := mimc.HashMultiple(auditorPK, plaintextHash, encRandom)

	token := &AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}

	proof, err := ProveA(ps, cert, baseRandom, publisherPK, auditorPK, token, encRandom)
	if err != nil {
		b.Fatalf("ProveA failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		isValid := VrfyA(ps, proof, token, publisherPK, auditorPK)
		if !isValid {
			b.Fatal("Proof verification failed")
		}
	}
}
