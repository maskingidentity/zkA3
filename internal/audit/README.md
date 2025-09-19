# Audit Module

The audit module provides regulatory compliance functionality for the zkA3 system, enabling authorized auditors to decrypt anonymous tokens and recover original user identities when required by law or regulation.

## Overview

The audit module implements the following key requirements:
- **Requirement 5.1**: Decrypt audit tokens using auditor's private key
- **Requirement 5.2**: Query original user ID from recovered certificates
- **Requirement 5.3**: Handle decryption failures appropriately
- **Requirement 5.4**: Record all audit activities in persistent logs

## Key Features

### 1. Audit Token Decryption
- Decrypts audit tokens using the auditor's private key
- Recovers both the original certificate and BaseID
- Provides detailed error handling for invalid tokens or keys

### 2. Identity Recovery
- Queries original user IDs from recovered certificates
- Validates certificates against the certificate store
- Ensures data integrity through certificate matching

### 3. Authorization Management
- Maintains a list of authorized auditors
- Enforces access control for audit operations
- Logs all authorization changes

### 4. Comprehensive Logging
- Records all audit activities with timestamps
- Persists logs to disk for regulatory compliance
- Provides filtering and search capabilities
- Generates audit statistics and reports

### 5. Security Features
- Thread-safe operations with proper mutex locking
- Secure error handling without information leakage
- Audit trail for all operations
- Authorization checks for sensitive operations

## Usage

### Basic Setup

```go
import "zka3-implementation/internal/audit"

// Create audit module with log file
auditModule := audit.NewAuditModule("audit.log")

// Set certificate manager for ID queries
auditModule.SetCertificateManager(certManager)

// Authorize an auditor
err := auditModule.AddAuthorizedAuditor("auditor_001")
```

### Performing an Audit

```go
// Complete audit operation (decrypt + query)
userID, baseID, err := auditModule.PerformAudit(
    "auditor_001",           // Auditor ID
    auditorPrivateKey,       // Auditor's private key
    auditToken,             // Encrypted audit token
)
if err != nil {
    log.Printf("Audit failed: %v", err)
    return
}

fmt.Printf("Original User ID: %s\n", userID)
```

### Manual Audit Steps

```go
// Step 1: Decrypt audit token
cert, baseID, err := auditModule.DecryptAuditToken(auditorSK, auditToken)
if err != nil {
    return err
}

// Step 2: Query original user ID
userID, err := auditModule.QueryOriginalID(cert)
if err != nil {
    return err
}
```

### Audit Logging

```go
// Log custom audit activity
log := &types.AuditLog{
    Timestamp: time.Now(),
    Activity:  "Manual Identity Verification",
    UserID:    "user123",
    AuditorID: "auditor_001",
    Success:   true,
    Details:   "Verified for compliance check",
}

err := auditModule.LogAuditActivity(log)
```

### Retrieving Audit Logs

```go
// Get all logs
allLogs, err := auditModule.GetAuditLogs("", nil, nil)

// Filter by auditor
auditorLogs, err := auditModule.GetAuditLogs("auditor_001", nil, nil)

// Filter by time range
startTime := time.Now().Add(-24 * time.Hour)
endTime := time.Now()
recentLogs, err := auditModule.GetAuditLogs("", &startTime, &endTime)
```

### Audit Statistics

```go
stats := auditModule.GetAuditStatistics()
fmt.Printf("Total logs: %d\n", stats["total_logs"])
fmt.Printf("Successful operations: %d\n", stats["successful_operations"])
fmt.Printf("Failed operations: %d\n", stats["failed_operations"])

// Activity breakdown
activities := stats["activity_breakdown"].(map[string]int)
for activity, count := range activities {
    fmt.Printf("%s: %d\n", activity, count)
}
```

## API Reference

### AuditModule

#### Constructor
- `NewAuditModule(logFile string) *AuditModule`: Creates a new audit module

#### Authorization Management
- `AddAuthorizedAuditor(auditorID string) error`: Authorizes an auditor
- `RemoveAuthorizedAuditor(auditorID string) error`: Removes auditor authorization
- `IsAuthorizedAuditor(auditorID string) bool`: Checks if auditor is authorized

#### Core Audit Operations
- `DecryptAuditToken(auditorSK []byte, auditToken []byte) (*Certificate, []byte, error)`: Decrypts audit token
- `QueryOriginalID(cert *Certificate) (string, error)`: Queries original user ID
- `PerformAudit(auditorID string, auditorSK []byte, auditToken []byte) (string, []byte, error)`: Complete audit operation

#### Logging and Monitoring
- `LogAuditActivity(log *AuditLog) error`: Records audit activity
- `GetAuditLogs(auditorID string, startTime, endTime *time.Time) ([]*AuditLog, error)`: Retrieves filtered logs
- `GetAuditStatistics() map[string]interface{}`: Returns audit statistics

#### Utility Functions
- `SetCertificateManager(certManager *CertificateManager)`: Sets certificate manager
- `LoadAuditLogs() error`: Loads logs from persistent storage
- `ClearAuditLogs() error`: Clears all audit logs

## Error Handling

The audit module uses the zkA3 error system with specific error codes:

- `ErrDecryptionFailed` (1400): Audit token decryption failed
- `ErrAuditLogFailed` (1401): Failed to log audit activity
- `ErrUnauthorizedAudit` (1402): Unauthorized audit attempt
- `ErrInvalidAuditToken` (1403): Invalid audit token provided

## Security Considerations

### Access Control
- Only authorized auditors can perform audit operations
- Authorization changes are logged for accountability
- Failed authorization attempts are recorded

### Data Protection
- Audit logs contain minimal sensitive information
- Private keys are never logged or stored
- Decrypted data is handled securely in memory

### Audit Trail
- All operations are logged with timestamps
- Logs are persisted to disk for regulatory compliance
- Log integrity is maintained through proper file handling

### Error Security
- Error messages don't leak sensitive information
- Failed operations are logged for security monitoring
- Proper error codes help with debugging without exposing internals

## Compliance Features

### Regulatory Requirements
- Comprehensive audit trails for regulatory compliance
- Authorized access control for sensitive operations
- Persistent logging for long-term record keeping
- Statistical reporting for compliance monitoring

### Data Retention
- Audit logs are stored persistently on disk
- JSON format for easy parsing and analysis
- Configurable log file location
- Support for log rotation (can be implemented externally)

## Testing

The module includes comprehensive tests covering:
- Authorization management
- Audit token decryption
- Identity recovery
- Logging functionality
- Error handling
- Integration scenarios

Run tests with:
```bash
go test ./internal/audit/...
```

## Integration

The audit module integrates with:
- **Anonymous Token Module**: For decrypting audit tokens
- **Certificate Module**: For validating and querying certificates
- **Setup Module**: For cryptographic key management
- **Types Module**: For shared data structures and error handling

## Performance Considerations

- Thread-safe operations with minimal lock contention
- Efficient in-memory log storage with disk persistence
- Optimized filtering for large log datasets
- Minimal memory footprint for long-running operations