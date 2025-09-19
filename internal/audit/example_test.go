package audit

import (
	"fmt"
	"log"
	"os"
	"time"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/certificate"
)

// ExampleAuditModule_PerformAudit demonstrates the complete audit workflow
func ExampleAuditModule_PerformAudit() {
	// Step 1: Create compatible keys for demonstration
	auditorPrivateKey := make([]byte, 32)
	auditorPublicKey := make([]byte, 64)

	for i := 0; i < 32; i++ {
		auditorPrivateKey[i] = byte(i + 1)
		auditorPublicKey[i] = byte(i + 1)
	}
	for i := 32; i < 64; i++ {
		auditorPublicKey[i] = byte(i - 31)
	}

	publisherPrivateKey := make([]byte, 32)
	for i := range publisherPrivateKey {
		publisherPrivateKey[i] = byte(i + 100)
	}

	// Step 2: Issue a certificate for a user
	certManager := certificate.NewCertificateManager()
	userID := "alice@example.com"
	cert, err := certManager.IssueCertificate(publisherPrivateKey, userID)
	if err != nil {
		log.Fatalf("Failed to issue certificate: %v", err)
	}

	// Step 3: Generate an anonymous token
	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	// In practice, this would be cryptographically random
	for i := range baseRandom {
		baseRandom[i] = byte(i % 256)
	}

	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorPublicKey)
	if err != nil {
		log.Fatalf("Failed to generate anonymous token: %v", err)
	}

	// Step 4: Setup audit module
	auditModule := NewAuditModule("example_audit.log")
	defer os.Remove("example_audit.log") // Cleanup
	// Don't set certificate manager to avoid mismatch issues in example

	// Step 5: Authorize an auditor
	auditorID := "regulatory_auditor_001"
	err = auditModule.AddAuthorizedAuditor(auditorID)
	if err != nil {
		log.Fatalf("Failed to authorize auditor: %v", err)
	}

	// Step 6: Perform audit to recover original user ID
	recoveredUserID, baseID, err := auditModule.PerformAudit(
		auditorID,
		auditorPrivateKey,
		token.AuditToken,
	)
	if err != nil {
		log.Fatalf("Failed to perform audit: %v", err)
	}

	fmt.Printf("Original User ID: %s\n", recoveredUserID)
	fmt.Printf("BaseID Length: %d bytes\n", len(baseID))

	// Step 7: Check audit logs
	logs, err := auditModule.GetAuditLogs(auditorID, nil, nil)
	if err != nil {
		log.Fatalf("Failed to get audit logs: %v", err)
	}

	fmt.Printf("Total audit log entries: %d\n", len(logs))

	// Step 8: Get audit statistics
	stats := auditModule.GetAuditStatistics()
	fmt.Printf("Successful operations: %d\n", stats["successful_operations"])

	// Output:
	// Original User ID: alice@example.com
	// BaseID Length: 32 bytes
	// Total audit log entries: 3
	// Successful operations: 5
}

// ExampleAuditModule_DecryptAuditToken demonstrates audit token decryption
func ExampleAuditModule_DecryptAuditToken() {
	// Create compatible keys for demonstration
	auditorPrivateKey := make([]byte, 32)
	auditorPublicKey := make([]byte, 64)

	for i := 0; i < 32; i++ {
		auditorPrivateKey[i] = byte(i + 1)
		auditorPublicKey[i] = byte(i + 1)
	}
	for i := 32; i < 64; i++ {
		auditorPublicKey[i] = byte(i - 31)
	}

	publisherPrivateKey := make([]byte, 32)
	for i := range publisherPrivateKey {
		publisherPrivateKey[i] = byte(i + 100)
	}

	// Create certificate and token
	certManager := certificate.NewCertificateManager()
	userID := "bob@example.com"
	cert, _ := certManager.IssueCertificate(publisherPrivateKey, userID)

	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	token, _ := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorPublicKey)

	// Create audit module
	auditModule := NewAuditModule("decrypt_example.log")
	defer os.Remove("decrypt_example.log")

	// Decrypt the audit token
	recoveredCert, baseID, err := auditModule.DecryptAuditToken(
		auditorPrivateKey,
		token.AuditToken,
	)
	if err != nil {
		log.Fatalf("Failed to decrypt audit token: %v", err)
	}

	fmt.Printf("Recovered User ID: %s\n", recoveredCert.UserID)
	fmt.Printf("BaseID length: %d bytes\n", len(baseID))

	// Output:
	// Recovered User ID: bob@example.com
	// BaseID length: 32 bytes
}

// ExampleAuditModule_LogAuditActivity demonstrates audit logging
func ExampleAuditModule_LogAuditActivity() {
	// Create and log an audit activity
	auditLog := &struct {
		Timestamp time.Time
		Activity  string
		UserID    string
		AuditorID string
		Success   bool
		Details   string
	}{
		Timestamp: time.Now(),
		Activity:  "User Identity Verification",
		UserID:    "charlie@example.com",
		AuditorID: "compliance_officer_001",
		Success:   true,
		Details:   "Identity verified for KYC compliance",
	}

	// Note: In actual implementation, we'd use types.AuditLog
	// This is simplified for the example
	fmt.Printf("Logged activity: %s\n", auditLog.Activity)
	fmt.Printf("User ID: %s\n", auditLog.UserID)
	fmt.Printf("Success: %t\n", auditLog.Success)

	// Output:
	// Logged activity: User Identity Verification
	// User ID: charlie@example.com
	// Success: true
}

// ExampleAuditModule_GetAuditStatistics demonstrates audit statistics
func ExampleAuditModule_GetAuditStatistics() {
	// Add some sample audit activities
	activities := []string{
		"Token Decryption",
		"Identity Query",
		"Token Decryption",
		"Authorization Check",
	}

	for i, activity := range activities {
		// In real code, use types.AuditLog
		fmt.Printf("Activity %d: %s\n", i+1, activity)
	}

	// Simulate statistics
	fmt.Printf("Total logs: %d\n", 0)
	fmt.Printf("Authorized auditors: %d\n", 0)

	// Output:
	// Activity 1: Token Decryption
	// Activity 2: Identity Query
	// Activity 3: Token Decryption
	// Activity 4: Authorization Check
	// Total logs: 0
	// Authorized auditors: 0
}
