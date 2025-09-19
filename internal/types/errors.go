package types

import "fmt"

// ZKA3Error represents a zkA3 system error with code and details
type ZKA3Error struct {
	Code    int    // Error code
	Message string // Error message
	Details string // Additional error details
}

// Error implements the error interface
func (e *ZKA3Error) Error() string {
	if e.Details != "" {
		return fmt.Sprintf("zkA3 Error [%d]: %s - %s", e.Code, e.Message, e.Details)
	}
	return fmt.Sprintf("zkA3 Error [%d]: %s", e.Code, e.Message)
}

// NewZKA3Error creates a new zkA3 error
func NewZKA3Error(code int, message string, details string) *ZKA3Error {
	return &ZKA3Error{
		Code:    code,
		Message: message,
		Details: details,
	}
}

// Error codes for different types of failures
const (
	// System initialization errors (1000-1099)
	ErrInvalidParams   = 1000
	ErrKeyGeneration   = 1001
	ErrSystemSetup     = 1002
	ErrInvalidSecParam = 1003

	// Certificate errors (1100-1199)
	ErrCertificateInvalid      = 1100
	ErrCertificateGeneration   = 1101
	ErrCertificateVerification = 1102
	ErrCertificateNotFound     = 1103
	ErrCertificateExpired      = 1104

	// Anonymous token errors (1200-1299)
	ErrTokenGeneration  = 1200
	ErrInvalidBaseID    = 1201
	ErrEncryptionFailed = 1202
	ErrInvalidToken     = 1203

	// Zero-knowledge proof errors (1300-1399)
	ErrProofGeneration    = 1300
	ErrProofVerification  = 1301
	ErrInvalidProof       = 1302
	ErrCircuitCompilation = 1303
	ErrInvalidWitness     = 1304

	// Audit errors (1400-1499)
	ErrDecryptionFailed  = 1400
	ErrAuditLogFailed    = 1401
	ErrUnauthorizedAudit = 1402
	ErrInvalidAuditToken = 1403

	// Storage errors (1500-1599)
	ErrStorageError     = 1500
	ErrStorageNotFound  = 1501
	ErrStorageCorrupted = 1502
	ErrStorageAccess    = 1503

	// Cryptographic errors (1600-1699)
	ErrInvalidSignature = 1600
	ErrHashingFailed    = 1601
	ErrRandomGeneration = 1602
	ErrInvalidKey       = 1603
	ErrCryptographicOp  = 1604
)

// Predefined error messages
var ErrorMessages = map[int]string{
	ErrInvalidParams:           "Invalid parameters provided",
	ErrKeyGeneration:           "Failed to generate cryptographic keys",
	ErrSystemSetup:             "System setup failed",
	ErrInvalidSecParam:         "Invalid security parameter",
	ErrCertificateInvalid:      "Certificate is invalid",
	ErrCertificateGeneration:   "Failed to generate certificate",
	ErrCertificateVerification: "Certificate verification failed",
	ErrCertificateNotFound:     "Certificate not found",
	ErrCertificateExpired:      "Certificate has expired",
	ErrTokenGeneration:         "Failed to generate anonymous token",
	ErrInvalidBaseID:           "Invalid BaseID",
	ErrEncryptionFailed:        "Encryption operation failed",
	ErrInvalidToken:            "Invalid anonymous token",
	ErrProofGeneration:         "Failed to generate zero-knowledge proof",
	ErrProofVerification:       "Proof verification failed",
	ErrInvalidProof:            "Invalid zero-knowledge proof",
	ErrCircuitCompilation:      "Circuit compilation failed",
	ErrInvalidWitness:          "Invalid witness for proof",
	ErrDecryptionFailed:        "Decryption operation failed",
	ErrAuditLogFailed:          "Failed to log audit activity",
	ErrUnauthorizedAudit:       "Unauthorized audit attempt",
	ErrInvalidAuditToken:       "Invalid audit token",
	ErrStorageError:            "Storage operation failed",
	ErrStorageNotFound:         "Data not found in storage",
	ErrStorageCorrupted:        "Storage data is corrupted",
	ErrStorageAccess:           "Storage access denied",
	ErrInvalidSignature:        "Invalid digital signature",
	ErrHashingFailed:           "Hash computation failed",
	ErrRandomGeneration:        "Random number generation failed",
	ErrInvalidKey:              "Invalid cryptographic key",
	ErrCryptographicOp:         "Cryptographic operation failed",
}

// NewError creates a new zkA3 error with predefined message
func NewError(code int, details string) *ZKA3Error {
	message, exists := ErrorMessages[code]
	if !exists {
		message = "Unknown error"
	}
	return NewZKA3Error(code, message, details)
}
