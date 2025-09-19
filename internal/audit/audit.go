package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/types"
)

// AuditModule handles audit operations with proper security and logging
type AuditModule struct {
	tokenGenerator     *anonymous.TokenGenerator
	certManager        *certificate.CertificateManager
	logs               []*types.AuditLog
	logFile            string
	mutex              sync.RWMutex
	authorizedAuditors map[string]bool // Authorized auditor IDs
}

// NewAuditModule creates a new audit module with proper initialization
func NewAuditModule(logFile string) *AuditModule {
	if logFile == "" {
		logFile = "audit.log"
	}

	return &AuditModule{
		tokenGenerator:     anonymous.NewTokenGenerator(),
		certManager:        certificate.NewCertificateManager(),
		logs:               make([]*types.AuditLog, 0),
		logFile:            logFile,
		authorizedAuditors: make(map[string]bool),
	}
}

// SetCertificateManager sets the certificate manager for querying original IDs
func (am *AuditModule) SetCertificateManager(certManager *certificate.CertificateManager) {
	am.mutex.Lock()
	defer am.mutex.Unlock()
	am.certManager = certManager
}

// AddAuthorizedAuditor adds an auditor to the authorized list
func (am *AuditModule) AddAuthorizedAuditor(auditorID string) error {
	if auditorID == "" {
		return types.NewError(types.ErrInvalidParams, "auditor ID cannot be empty")
	}

	am.mutex.Lock()
	defer am.mutex.Unlock()
	am.authorizedAuditors[auditorID] = true

	// Log the authorization
	log := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Auditor Authorization Added",
		AuditorID: auditorID,
		Success:   true,
		Details:   fmt.Sprintf("Auditor %s has been authorized", auditorID),
	}
	am.appendLog(log)

	return nil
}

// RemoveAuthorizedAuditor removes an auditor from the authorized list
func (am *AuditModule) RemoveAuthorizedAuditor(auditorID string) error {
	if auditorID == "" {
		return types.NewError(types.ErrInvalidParams, "auditor ID cannot be empty")
	}

	am.mutex.Lock()
	defer am.mutex.Unlock()
	delete(am.authorizedAuditors, auditorID)

	// Log the deauthorization
	log := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Auditor Authorization Removed",
		AuditorID: auditorID,
		Success:   true,
		Details:   fmt.Sprintf("Auditor %s has been deauthorized", auditorID),
	}
	am.appendLog(log)

	return nil
}

// IsAuthorizedAuditor checks if an auditor is authorized
func (am *AuditModule) IsAuthorizedAuditor(auditorID string) bool {
	am.mutex.RLock()
	defer am.mutex.RUnlock()
	return am.authorizedAuditors[auditorID]
}

// DecryptAuditToken decrypts an audit token to recover the certificate and BaseID
// Implements requirement 5.1: Decrypt audit token using auditor's private key
func (am *AuditModule) DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error) {
	if len(auditorSK) == 0 {
		return nil, nil, types.NewError(types.ErrInvalidKey, "auditor private key cannot be empty")
	}
	if len(auditToken) == 0 {
		return nil, nil, types.NewError(types.ErrInvalidAuditToken, "audit token cannot be empty")
	}

	// Use the token generator's decryption functionality
	cert, baseID, err := am.tokenGenerator.DecryptAuditToken(auditorSK, auditToken)
	if err != nil {
		// Log the failed decryption attempt
		log := &types.AuditLog{
			Timestamp: time.Now(),
			Activity:  "Audit Token Decryption Failed",
			Success:   false,
			Details:   fmt.Sprintf("Failed to decrypt audit token: %v", err),
		}
		am.LogAuditActivity(log)
		return nil, nil, err
	}

	// Log successful decryption (without sensitive details)
	log := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Audit Token Decrypted",
		UserID:    cert.UserID,
		Success:   true,
		Details:   "Audit token successfully decrypted",
	}
	am.LogAuditActivity(log)

	return cert, baseID, nil
}

// QueryOriginalID queries the original user ID from a certificate
// Implements requirement 5.2: Query original user ID using certificate
func (am *AuditModule) QueryOriginalID(cert *types.Certificate) (string, error) {
	if cert == nil {
		return "", types.NewError(types.ErrInvalidParams, "certificate cannot be nil")
	}

	// The certificate already contains the user ID
	userID := cert.UserID

	// Optionally verify the certificate exists in the certificate store
	if am.certManager != nil {
		storedCert, err := am.certManager.GetCertificate(userID)
		if err != nil {
			// Log the query attempt but don't fail - certificate might be valid but not in local store
			log := &types.AuditLog{
				Timestamp: time.Now(),
				Activity:  "Certificate Store Query Failed",
				UserID:    userID,
				Success:   false,
				Details:   fmt.Sprintf("Certificate not found in local store (may still be valid): %v", err),
			}
			am.LogAuditActivity(log)
			// Don't return error - proceed with the certificate from audit token
		} else {
			// Verify the certificates match (basic integrity check)
			if !certificatesMatch(cert, storedCert) {
				log := &types.AuditLog{
					Timestamp: time.Now(),
					Activity:  "Certificate Mismatch Detected",
					UserID:    userID,
					Success:   false,
					Details:   "Provided certificate does not match stored certificate",
				}
				am.LogAuditActivity(log)
				return "", types.NewError(types.ErrCertificateInvalid, "certificate mismatch detected")
			}
		}
	}

	// Log successful query
	log := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Original ID Queried",
		UserID:    userID,
		Success:   true,
		Details:   "Original user ID successfully retrieved",
	}
	am.LogAuditActivity(log)

	return userID, nil
}

// LogAuditActivity logs an audit activity to memory and persistent storage
// Implements requirement 5.4: Record audit activities in logs
func (am *AuditModule) LogAuditActivity(log *types.AuditLog) error {
	if log == nil {
		return types.NewError(types.ErrInvalidParams, "audit log cannot be nil")
	}

	// Ensure timestamp is set
	if log.Timestamp.IsZero() {
		log.Timestamp = time.Now()
	}

	am.mutex.Lock()
	defer am.mutex.Unlock()

	// Add to memory logs
	am.logs = append(am.logs, log)

	// Persist to file
	if err := am.persistLog(log); err != nil {
		return types.NewError(types.ErrAuditLogFailed, fmt.Sprintf("failed to persist audit log: %v", err))
	}

	return nil
}

// GetAuditLogs retrieves audit logs with optional filtering
// Implements enhanced audit log retrieval with filtering capabilities
func (am *AuditModule) GetAuditLogs(auditorID string, startTime, endTime *time.Time) ([]*types.AuditLog, error) {
	am.mutex.RLock()
	defer am.mutex.RUnlock()

	var filteredLogs []*types.AuditLog

	for _, log := range am.logs {
		// Filter by auditor ID if specified
		if auditorID != "" && log.AuditorID != auditorID {
			continue
		}

		// Filter by time range if specified
		if startTime != nil && log.Timestamp.Before(*startTime) {
			continue
		}
		if endTime != nil && log.Timestamp.After(*endTime) {
			continue
		}

		filteredLogs = append(filteredLogs, log)
	}

	return filteredLogs, nil
}

// PerformAudit performs a complete audit operation: decrypt token and query original ID
// This is a convenience method that combines decryption and ID query with proper authorization
func (am *AuditModule) PerformAudit(auditorID string, auditorSK []byte, auditToken []byte) (string, []byte, error) {
	// Check authorization
	if !am.IsAuthorizedAuditor(auditorID) {
		log := &types.AuditLog{
			Timestamp: time.Now(),
			Activity:  "Unauthorized Audit Attempt",
			AuditorID: auditorID,
			Success:   false,
			Details:   fmt.Sprintf("Auditor %s is not authorized to perform audits", auditorID),
		}
		am.LogAuditActivity(log)
		return "", nil, types.NewError(types.ErrUnauthorizedAudit, fmt.Sprintf("auditor %s is not authorized", auditorID))
	}

	// Log audit start
	startLog := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Audit Started",
		AuditorID: auditorID,
		Success:   true,
		Details:   "Audit operation initiated",
	}
	am.LogAuditActivity(startLog)

	// Decrypt the audit token
	cert, baseID, err := am.DecryptAuditToken(auditorSK, auditToken)
	if err != nil {
		return "", nil, err
	}

	// Query the original ID
	userID, err := am.QueryOriginalID(cert)
	if err != nil {
		return "", nil, err
	}

	// Log successful audit completion
	completeLog := &types.AuditLog{
		Timestamp: time.Now(),
		Activity:  "Audit Completed",
		UserID:    userID,
		AuditorID: auditorID,
		Success:   true,
		Details:   "Audit operation completed successfully",
	}
	am.LogAuditActivity(completeLog)

	return userID, baseID, nil
}

// LoadAuditLogs loads audit logs from persistent storage
func (am *AuditModule) LoadAuditLogs() error {
	am.mutex.Lock()
	defer am.mutex.Unlock()

	if _, err := os.Stat(am.logFile); os.IsNotExist(err) {
		// Log file doesn't exist, which is fine for a new system
		return nil
	}

	file, err := os.Open(am.logFile)
	if err != nil {
		return types.NewError(types.ErrStorageAccess, fmt.Sprintf("failed to open log file: %v", err))
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var logs []*types.AuditLog

	for decoder.More() {
		var log types.AuditLog
		if err := decoder.Decode(&log); err != nil {
			return types.NewError(types.ErrStorageCorrupted, fmt.Sprintf("failed to decode log entry: %v", err))
		}
		logs = append(logs, &log)
	}

	am.logs = logs
	return nil
}

// ClearAuditLogs clears all audit logs (use with caution)
func (am *AuditModule) ClearAuditLogs() error {
	am.mutex.Lock()
	defer am.mutex.Unlock()

	am.logs = make([]*types.AuditLog, 0)

	// Remove the log file
	if err := os.Remove(am.logFile); err != nil && !os.IsNotExist(err) {
		return types.NewError(types.ErrStorageError, fmt.Sprintf("failed to remove log file: %v", err))
	}

	return nil
}

// GetAuditStatistics returns statistics about audit activities
func (am *AuditModule) GetAuditStatistics() map[string]interface{} {
	am.mutex.RLock()
	defer am.mutex.RUnlock()

	stats := make(map[string]interface{})
	stats["total_logs"] = len(am.logs)
	stats["authorized_auditors"] = len(am.authorizedAuditors)

	// Count successful vs failed operations
	successful := 0
	failed := 0
	for _, log := range am.logs {
		if log.Success {
			successful++
		} else {
			failed++
		}
	}
	stats["successful_operations"] = successful
	stats["failed_operations"] = failed

	// Activity breakdown
	activities := make(map[string]int)
	for _, log := range am.logs {
		activities[log.Activity]++
	}
	stats["activity_breakdown"] = activities

	return stats
}

// Helper methods

// appendLog adds a log to the in-memory collection (assumes mutex is held)
func (am *AuditModule) appendLog(log *types.AuditLog) {
	am.logs = append(am.logs, log)
}

// persistLog writes a single log entry to the persistent storage
func (am *AuditModule) persistLog(log *types.AuditLog) error {
	// Ensure the directory exists
	dir := filepath.Dir(am.logFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %v", err)
	}

	// Open file in append mode
	file, err := os.OpenFile(am.logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to open log file: %v", err)
	}
	defer file.Close()

	// Encode and write the log entry
	encoder := json.NewEncoder(file)
	if err := encoder.Encode(log); err != nil {
		return fmt.Errorf("failed to encode log entry: %v", err)
	}

	return nil
}

// certificatesMatch compares two certificates for equality
func certificatesMatch(cert1, cert2 *types.Certificate) bool {
	if cert1 == nil || cert2 == nil {
		return false
	}

	return cert1.UserID == cert2.UserID &&
		string(cert1.Signature) == string(cert2.Signature) &&
		cert1.Timestamp.Equal(cert2.Timestamp) &&
		string(cert1.Nonce) == string(cert2.Nonce)
}
