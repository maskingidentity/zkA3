package test

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/audit"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/setup"
	"zka3-implementation/internal/types"
	"zka3-implementation/internal/zkproof"
)

// TestFullWorkflowIntegration tests the complete zkA3 workflow from setup to audit
// Implements requirement 6.3: Complete workflow integration testing
func TestFullWorkflowIntegration(t *testing.T) {
	t.Log("Starting full workflow integration test...")

	// Step 1: System Setup
	t.Log("Step 1: System initialization...")
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}
	t.Logf("✓ System parameters generated (CRS size: %d bytes)", len(params.CRS))

	// Step 2: Key Generation
	t.Log("Step 2: Key generation...")
	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Auditor key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Publisher key generation failed: %v", err)
	}
	t.Log("✓ Auditor and publisher keys generated")

	// Step 3: Certificate Management
	t.Log("Step 3: Certificate issuance and verification...")
	certManager := certificate.NewCertificateManager()
	userID := "integration_test_user_001"

	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
	if err != nil {
		t.Fatalf("Certificate issuance failed: %v", err)
	}

	// Verify the certificate
	isValid := certManager.VerifyCertificate(publisherKeys.PublicKey, userID, cert)
	if !isValid {
		t.Fatal("Certificate verification failed")
	}
	t.Logf("✓ Certificate issued and verified for user: %s", userID)

	// Step 4: Anonymous Token Generation
	t.Log("Step 4: Anonymous token generation...")
	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	if _, err := rand.Read(baseRandom); err != nil {
		t.Fatalf("Failed to generate base random: %v", err)
	}

	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Anonymous token generation failed: %v", err)
	}
	t.Logf("✓ Anonymous token generated (BaseID: %x...)", token.BaseID[:8])

	// Step 5: Zero-Knowledge Proof System
	t.Log("Step 5: Zero-knowledge proof operations...")
	ps := zkproof.NewProofSystem()
	if err := ps.Setup(); err != nil {
		t.Fatalf("Proof system setup failed: %v", err)
	}

	// Get circuit info
	info, err := ps.GetCircuitInfo()
	if err != nil {
		t.Fatalf("Failed to get circuit info: %v", err)
	}
	t.Logf("✓ Proof system setup complete (constraints: %v)", info["constraints"])

	// Step 6: Audit Operations
	t.Log("Step 6: Audit operations...")
	auditModule := audit.NewAuditModule("test_audit.log")
	auditModule.SetCertificateManager(certManager)

	auditorID := "test_auditor_001"
	if err := auditModule.AddAuthorizedAuditor(auditorID); err != nil {
		t.Fatalf("Failed to authorize auditor: %v", err)
	}

	// Perform audit
	recoveredUserID, recoveredBaseID, err := auditModule.PerformAudit(auditorID, auditorKeys.PrivateKey, token.AuditToken)
	if err != nil {
		t.Fatalf("Audit operation failed: %v", err)
	}

	if recoveredUserID != userID {
		t.Fatalf("Audit recovered wrong user ID: expected %s, got %s", userID, recoveredUserID)
	}

	if string(recoveredBaseID) != string(token.BaseID) {
		t.Fatal("Audit recovered wrong BaseID")
	}
	t.Logf("✓ Audit completed successfully, recovered user: %s", recoveredUserID)

	// Step 7: Verify audit logs
	t.Log("Step 7: Audit log verification...")
	logs, err := auditModule.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get audit logs: %v", err)
	}

	if len(logs) == 0 {
		t.Fatal("No audit logs found")
	}
	t.Logf("✓ Audit logs verified (%d entries)", len(logs))

	// Step 8: Statistics and cleanup
	stats := auditModule.GetAuditStatistics()
	t.Logf("✓ Audit statistics: %v successful operations", stats["successful_operations"])

	t.Log("✅ Full workflow integration test completed successfully!")
}

// TestMultiUserWorkflow tests the system with multiple users
func TestMultiUserWorkflow(t *testing.T) {
	t.Log("Starting multi-user workflow test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Auditor key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Publisher key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()
	auditModule := audit.NewAuditModule("multi_user_audit.log")
	auditModule.SetCertificateManager(certManager)
	auditModule.AddAuthorizedAuditor("auditor_001")

	// Test with multiple users
	users := []string{"alice", "bob", "charlie", "diana", "eve"}
	tokens := make(map[string]*types.AnonymousToken)

	for _, userID := range users {
		t.Logf("Processing user: %s", userID)

		// Issue certificate
		cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
		if err != nil {
			t.Fatalf("Certificate issuance failed for %s: %v", userID, err)
		}

		// Generate anonymous token
		baseRandom := make([]byte, 32)
		rand.Read(baseRandom)

		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			t.Fatalf("Token generation failed for %s: %v", userID, err)
		}

		tokens[userID] = token
		t.Logf("✓ Token generated for %s", userID)
	}

	// Verify all tokens can be audited
	for userID, token := range tokens {
		recoveredUserID, _, err := auditModule.PerformAudit("auditor_001", auditorKeys.PrivateKey, token.AuditToken)
		if err != nil {
			t.Fatalf("Audit failed for %s: %v", userID, err)
		}

		if recoveredUserID != userID {
			t.Fatalf("Wrong user recovered for %s: got %s", userID, recoveredUserID)
		}
	}

	t.Logf("✅ Multi-user workflow test completed successfully for %d users!", len(users))
}

// TestErrorHandlingIntegration tests error handling across modules
func TestErrorHandlingIntegration(t *testing.T) {
	t.Log("Starting error handling integration test...")

	// Test invalid system parameters
	setupModule := setup.NewSetupModule()
	_, err := setupModule.Setup(50) // Too low security parameter
	if err == nil {
		t.Error("Expected error for low security parameter")
	}

	// Test with valid parameters
	_, err = setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Valid setup failed: %v", err)
	}

	// Test invalid key operations
	certManager := certificate.NewCertificateManager()
	_, err = certManager.IssueCertificate([]byte{}, "test_user")
	if err == nil {
		t.Error("Expected error for empty private key")
	}

	_, err = certManager.IssueCertificate([]byte("invalid_key"), "")
	if err == nil {
		t.Error("Expected error for empty user ID")
	}

	// Test invalid token operations
	tokenGen := anonymous.NewTokenGenerator()
	_, err = tokenGen.GenerateAnonymousToken(nil, []byte("random"), []byte("key"))
	if err == nil {
		t.Error("Expected error for nil certificate")
	}

	// Test invalid audit operations
	auditModule := audit.NewAuditModule("error_test_audit.log")
	_, _, err = auditModule.DecryptAuditToken([]byte{}, []byte("token"))
	if err == nil {
		t.Error("Expected error for empty auditor key")
	}

	t.Log("✅ Error handling integration test completed successfully!")
}

// TestConcurrentOperations tests concurrent access to the system
func TestConcurrentOperations(t *testing.T) {
	t.Log("Starting concurrent operations test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	// Test concurrent certificate issuance
	numGoroutines := 10
	results := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			userID := fmt.Sprintf("concurrent_user_%d", id)

			// Issue certificate
			cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
			if err != nil {
				results <- fmt.Errorf("certificate issuance failed for %s: %v", userID, err)
				return
			}

			// Verify certificate
			if !certManager.VerifyCertificate(publisherKeys.PublicKey, userID, cert) {
				results <- fmt.Errorf("certificate verification failed for %s", userID)
				return
			}

			// Generate token
			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			_, err = tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
			if err != nil {
				results <- fmt.Errorf("token generation failed for %s: %v", userID, err)
				return
			}

			results <- nil
		}(i)
	}

	// Wait for all goroutines to complete
	for i := 0; i < numGoroutines; i++ {
		if err := <-results; err != nil {
			t.Errorf("Concurrent operation failed: %v", err)
		}
	}

	t.Log("✅ Concurrent operations test completed successfully!")
}

// TestSystemRecovery tests system recovery from various failure scenarios
func TestSystemRecovery(t *testing.T) {
	t.Log("Starting system recovery test...")

	// Test audit log recovery
	auditModule := audit.NewAuditModule("recovery_test_audit.log")

	// Add some audit logs
	log1 := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Test Activity 1",
		Success:   true,
		Details:   "Test details 1",
	}

	log2 := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Test Activity 2",
		Success:   false,
		Details:   "Test details 2",
	}

	auditModule.LogAuditActivity(log1)
	auditModule.LogAuditActivity(log2)

	// Create new audit module and load logs
	newAuditModule := audit.NewAuditModule("recovery_test_audit.log")
	err := newAuditModule.LoadAuditLogs()
	if err != nil {
		t.Fatalf("Failed to load audit logs: %v", err)
	}

	logs, err := newAuditModule.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get loaded logs: %v", err)
	}

	if len(logs) < 2 {
		t.Fatalf("Expected at least 2 logs, got %d", len(logs))
	}

	// Clean up
	newAuditModule.ClearAuditLogs()

	t.Log("✅ System recovery test completed successfully!")
}
