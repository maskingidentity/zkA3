package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/types"
)

func TestNewAuditModule(t *testing.T) {
	// Test with default log file
	am1 := NewAuditModule("")
	if am1.logFile != "audit.log" {
		t.Errorf("Expected default log file 'audit.log', got %s", am1.logFile)
	}

	// Test with custom log file
	customLogFile := "custom_audit.log"
	am2 := NewAuditModule(customLogFile)
	if am2.logFile != customLogFile {
		t.Errorf("Expected log file '%s', got %s", customLogFile, am2.logFile)
	}

	// Verify initialization
	if am2.tokenGenerator == nil {
		t.Error("Token generator should be initialized")
	}
	if am2.certManager == nil {
		t.Error("Certificate manager should be initialized")
	}
	if am2.logs == nil {
		t.Error("Logs slice should be initialized")
	}
	if am2.authorizedAuditors == nil {
		t.Error("Authorized auditors map should be initialized")
	}
}

func TestAuditorAuthorization(t *testing.T) {
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	auditorID := "auditor123"

	// Initially, auditor should not be authorized
	if am.IsAuthorizedAuditor(auditorID) {
		t.Error("Auditor should not be authorized initially")
	}

	// Add authorization
	err := am.AddAuthorizedAuditor(auditorID)
	if err != nil {
		t.Fatalf("Failed to add authorized auditor: %v", err)
	}

	// Check authorization
	if !am.IsAuthorizedAuditor(auditorID) {
		t.Error("Auditor should be authorized after adding")
	}

	// Remove authorization
	err = am.RemoveAuthorizedAuditor(auditorID)
	if err != nil {
		t.Fatalf("Failed to remove authorized auditor: %v", err)
	}

	// Check authorization is removed
	if am.IsAuthorizedAuditor(auditorID) {
		t.Error("Auditor should not be authorized after removal")
	}

	// Test invalid auditor ID
	err = am.AddAuthorizedAuditor("")
	if err == nil {
		t.Error("Should fail with empty auditor ID")
	}
}

func TestDecryptAuditToken(t *testing.T) {
	// Create simple compatible keys for testing
	// In the anonymous module, encryption uses first 32 bytes as AES key
	auditorPrivateKey := make([]byte, 32)
	auditorPublicKey := make([]byte, 64) // First 32 bytes will be used for encryption

	// Fill with test data
	for i := 0; i < 32; i++ {
		auditorPrivateKey[i] = byte(i + 1)
		auditorPublicKey[i] = byte(i + 1) // Same as private key for this test
	}
	for i := 32; i < 64; i++ {
		auditorPublicKey[i] = byte(i - 31)
	}

	publisherPrivateKey := make([]byte, 32)
	for i := range publisherPrivateKey {
		publisherPrivateKey[i] = byte(i + 100)
	}

	// Create certificate
	certManager := certificate.NewCertificateManager()
	userID := "test_user_123"
	cert, err := certManager.IssueCertificate(publisherPrivateKey, userID)
	if err != nil {
		t.Fatalf("Failed to issue certificate: %v", err)
	}

	// Generate anonymous token
	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	for i := range baseRandom {
		baseRandom[i] = byte(i)
	}

	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorPublicKey)
	if err != nil {
		t.Fatalf("Failed to generate anonymous token: %v", err)
	}

	// Test audit module
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	// Test successful decryption
	recoveredCert, baseID, err := am.DecryptAuditToken(auditorPrivateKey, token.AuditToken)
	if err != nil {
		t.Fatalf("Failed to decrypt audit token: %v", err)
	}

	if recoveredCert.UserID != userID {
		t.Errorf("Expected user ID %s, got %s", userID, recoveredCert.UserID)
	}

	if len(baseID) != 32 {
		t.Errorf("Expected BaseID length 32, got %d", len(baseID))
	}

	// Test with invalid parameters
	_, _, err = am.DecryptAuditToken(nil, token.AuditToken)
	if err == nil {
		t.Error("Should fail with nil auditor key")
	}

	_, _, err = am.DecryptAuditToken(auditorPrivateKey, nil)
	if err == nil {
		t.Error("Should fail with nil audit token")
	}

	// Test with wrong key
	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = byte(255 - i)
	}
	_, _, err = am.DecryptAuditToken(wrongKey, token.AuditToken)
	if err == nil {
		t.Error("Should fail with wrong auditor key")
	}
}

func TestQueryOriginalID(t *testing.T) {
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	// Create a test certificate
	userID := "test_user_456"
	cert := &types.Certificate{
		UserID:    userID,
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, 32),
	}

	// Test successful query without certificate manager
	retrievedID, err := am.QueryOriginalID(cert)
	if err != nil {
		t.Fatalf("Failed to query original ID: %v", err)
	}

	if retrievedID != userID {
		t.Errorf("Expected user ID %s, got %s", userID, retrievedID)
	}

	// Test with nil certificate
	_, err = am.QueryOriginalID(nil)
	if err == nil {
		t.Error("Should fail with nil certificate")
	}

	// Test with certificate manager integration
	certManager := certificate.NewCertificateManager()
	am.SetCertificateManager(certManager)

	// Create a proper certificate using the certificate manager
	publisherPrivateKey := make([]byte, 32)
	for i := range publisherPrivateKey {
		publisherPrivateKey[i] = byte(i + 100)
	}

	properCert, err := certManager.IssueCertificate(publisherPrivateKey, userID)
	if err != nil {
		t.Fatalf("Failed to issue proper certificate: %v", err)
	}

	// Query should work with properly issued certificate
	retrievedID, err = am.QueryOriginalID(properCert)
	if err != nil {
		t.Fatalf("Failed to query original ID with cert manager: %v", err)
	}

	if retrievedID != userID {
		t.Errorf("Expected user ID %s, got %s", userID, retrievedID)
	}

	// Test with certificate not in store (should still work but log warning)
	unknownCert := &types.Certificate{
		UserID:    "unknown_user",
		Signature: make([]byte, 64),
		Timestamp: time.Now(),
		Nonce:     make([]byte, 32),
	}

	retrievedUnknownID, err := am.QueryOriginalID(unknownCert)
	if err != nil {
		t.Errorf("Should work even with certificate not in store: %v", err)
	}
	if retrievedUnknownID != "unknown_user" {
		t.Errorf("Expected unknown_user, got %s", retrievedUnknownID)
	}
}

func TestLogAuditActivity(t *testing.T) {
	tempDir := t.TempDir()
	logFile := filepath.Join(tempDir, "test_audit.log")
	am := NewAuditModule(logFile)

	// Test logging
	log := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Test Activity",
		UserID:    "test_user",
		AuditorID: "test_auditor",
		Success:   true,
		Details:   "Test details",
	}

	err := am.LogAuditActivity(log)
	if err != nil {
		t.Fatalf("Failed to log audit activity: %v", err)
	}

	// Verify log was added to memory
	logs, err := am.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get audit logs: %v", err)
	}

	if len(logs) != 1 {
		t.Errorf("Expected 1 log entry, got %d", len(logs))
	}

	if logs[0].Activity != "Test Activity" {
		t.Errorf("Expected activity 'Test Activity', got %s", logs[0].Activity)
	}

	// Test with nil log
	err = am.LogAuditActivity(nil)
	if err == nil {
		t.Error("Should fail with nil log")
	}
}

func TestGetAuditLogs(t *testing.T) {
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	// Add test logs
	now := time.Now()
	logs := []*types.AuditLog{
		{
			Timestamp: now.Add(-2 * time.Hour),
			Activity:  "Activity 1",
			AuditorID: "auditor1",
			Success:   true,
		},
		{
			Timestamp: now.Add(-1 * time.Hour),
			Activity:  "Activity 2",
			AuditorID: "auditor2",
			Success:   false,
		},
		{
			Timestamp: now,
			Activity:  "Activity 3",
			AuditorID: "auditor1",
			Success:   true,
		},
	}

	for _, log := range logs {
		err := am.LogAuditActivity(log)
		if err != nil {
			t.Fatalf("Failed to log activity: %v", err)
		}
	}

	// Test getting all logs
	allLogs, err := am.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get all logs: %v", err)
	}
	if len(allLogs) < 3 { // May have additional logs from authorization
		t.Errorf("Expected at least 3 logs, got %d", len(allLogs))
	}

	// Test filtering by auditor
	auditor1Logs, err := am.GetAuditLogs("auditor1", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get auditor1 logs: %v", err)
	}

	auditor1Count := 0
	for _, log := range auditor1Logs {
		if log.AuditorID == "auditor1" {
			auditor1Count++
		}
	}
	if auditor1Count != 2 {
		t.Errorf("Expected 2 logs for auditor1, got %d", auditor1Count)
	}

	// Test time filtering
	startTime := now.Add(-90 * time.Minute)
	recentLogs, err := am.GetAuditLogs("", &startTime, nil)
	if err != nil {
		t.Fatalf("Failed to get recent logs: %v", err)
	}

	recentCount := 0
	for _, log := range recentLogs {
		if log.Timestamp.After(startTime) {
			recentCount++
		}
	}
	if recentCount < 2 {
		t.Errorf("Expected at least 2 recent logs, got %d", recentCount)
	}
}

func TestPerformAudit(t *testing.T) {
	// Create compatible keys for testing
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
	userID := "audit_test_user"
	cert, err := certManager.IssueCertificate(publisherPrivateKey, userID)
	if err != nil {
		t.Fatalf("Failed to issue certificate: %v", err)
	}

	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorPublicKey)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// Test audit module
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	// Don't set certificate manager initially to avoid mismatch issues
	// The audit module will work without it for basic functionality

	auditorID := "authorized_auditor"

	// Test unauthorized audit
	_, _, err = am.PerformAudit(auditorID, auditorPrivateKey, token.AuditToken)
	if err == nil {
		t.Error("Should fail with unauthorized auditor")
	}

	// Authorize auditor
	err = am.AddAuthorizedAuditor(auditorID)
	if err != nil {
		t.Fatalf("Failed to authorize auditor: %v", err)
	}

	// Test successful audit
	retrievedUserID, baseID, err := am.PerformAudit(auditorID, auditorPrivateKey, token.AuditToken)
	if err != nil {
		t.Fatalf("Failed to perform audit: %v", err)
	}

	if retrievedUserID != userID {
		t.Errorf("Expected user ID %s, got %s", userID, retrievedUserID)
	}

	if len(baseID) != 32 {
		t.Errorf("Expected BaseID length 32, got %d", len(baseID))
	}

	// Verify audit logs were created
	logs, err := am.GetAuditLogs(auditorID, nil, nil)
	if err != nil {
		t.Fatalf("Failed to get audit logs: %v", err)
	}

	// Should have logs for: authorization, audit start, decryption, query, completion
	if len(logs) < 4 {
		t.Errorf("Expected at least 4 log entries, got %d", len(logs))
	}
}

func TestAuditStatistics(t *testing.T) {
	am := NewAuditModule("test_audit.log")
	defer os.Remove("test_audit.log")

	// Add some test logs
	logs := []*types.AuditLog{
		{Activity: "Test 1", Success: true},
		{Activity: "Test 2", Success: false},
		{Activity: "Test 1", Success: true},
	}

	for _, log := range logs {
		err := am.LogAuditActivity(log)
		if err != nil {
			t.Fatalf("Failed to log activity: %v", err)
		}
	}

	stats := am.GetAuditStatistics()

	// Check total logs
	totalLogs, ok := stats["total_logs"].(int)
	if !ok || totalLogs < 3 {
		t.Errorf("Expected at least 3 total logs, got %v", stats["total_logs"])
	}

	// Check successful operations
	successful, ok := stats["successful_operations"].(int)
	if !ok || successful < 2 {
		t.Errorf("Expected at least 2 successful operations, got %v", stats["successful_operations"])
	}

	// Check failed operations
	failed, ok := stats["failed_operations"].(int)
	if !ok || failed < 1 {
		t.Errorf("Expected at least 1 failed operation, got %v", stats["failed_operations"])
	}

	// Check activity breakdown
	activities, ok := stats["activity_breakdown"].(map[string]int)
	if !ok {
		t.Error("Activity breakdown should be a map[string]int")
	} else {
		if activities["Test 1"] < 2 {
			t.Errorf("Expected at least 2 'Test 1' activities, got %d", activities["Test 1"])
		}
	}
}

func TestLoadAndClearAuditLogs(t *testing.T) {
	tempDir := t.TempDir()
	logFile := filepath.Join(tempDir, "test_audit.log")

	// Create audit module and add some logs
	am1 := NewAuditModule(logFile)

	log := &types.AuditLog{
		Activity: "Test Load",
		Success:  true,
	}
	err := am1.LogAuditActivity(log)
	if err != nil {
		t.Fatalf("Failed to log activity: %v", err)
	}

	// Create new audit module and load logs
	am2 := NewAuditModule(logFile)
	err = am2.LoadAuditLogs()
	if err != nil {
		t.Fatalf("Failed to load audit logs: %v", err)
	}

	logs, err := am2.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get logs: %v", err)
	}

	if len(logs) == 0 {
		t.Error("Expected to load at least 1 log entry")
	}

	// Test clear logs
	err = am2.ClearAuditLogs()
	if err != nil {
		t.Fatalf("Failed to clear audit logs: %v", err)
	}

	logs, err = am2.GetAuditLogs("", nil, nil)
	if err != nil {
		t.Fatalf("Failed to get logs after clear: %v", err)
	}

	if len(logs) != 0 {
		t.Errorf("Expected 0 logs after clear, got %d", len(logs))
	}

	// Verify log file was removed
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Error("Log file should be removed after clear")
	}
}
