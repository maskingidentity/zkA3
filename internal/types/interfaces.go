package types

import (
	"time"
)

// SetupInterface defines the interface for system initialization
type SetupInterface interface {
	// Setup initializes the system with given security parameter
	// Returns system parameters including CRS and public parameters
	Setup(securityParam int) (*SystemParams, error)

	// GenerateAuditorKeys generates encryption/decryption key pair for auditor
	GenerateAuditorKeys(params *SystemParams) (*KeyPair, error)

	// GeneratePublisherKeys generates signing/verification key pair for publisher
	GeneratePublisherKeys(params *SystemParams) (*KeyPair, error)

	// ValidateKeys validates the correctness of generated keys
	ValidateKeys(keyPair *KeyPair) error
}

// CertificateInterface defines the interface for certificate management
type CertificateInterface interface {
	// IssueCertificate creates a digital certificate for a user ID
	// Signs the user ID with publisher's private key
	IssueCertificate(publisherSK []byte, userID string) (*Certificate, error)

	// VerifyCertificate verifies the validity of a certificate
	// Uses publisher's public key to verify the signature
	VerifyCertificate(publisherPK []byte, userID string, cert *Certificate) bool

	// StoreCertificate stores the (userID, certificate) mapping
	StoreCertificate(userID string, cert *Certificate) error

	// GetCertificate retrieves a certificate by user ID
	GetCertificate(userID string) (*Certificate, error)

	// ListCertificates returns all stored certificates
	ListCertificates() (map[string]*Certificate, error)
}

// AnonymousInterface defines the interface for anonymous token operations
type AnonymousInterface interface {
	// GenerateAnonymousToken creates an anonymous token from certificate
	// Computes BaseID = H(cert||r_base) and AuditToken = Enc(pk_aud, cert||baseid)
	GenerateAnonymousToken(cert *Certificate, baseRandom []byte, auditorPK []byte) (*AnonymousToken, error)

	// GenerateProof creates a zero-knowledge proof for the anonymous token
	// Proves knowledge of valid certificate without revealing it
	GenerateProof(params *SystemParams, inputs *ProofInputs) (*ZKProof, error)

	// VerifyProof verifies a zero-knowledge proof
	// Returns true if the proof is valid, false otherwise
	VerifyProof(params *SystemParams, inputs *VerificationInputs) bool

	// ComputeBaseID computes the deterministic cross-chain identifier
	ComputeBaseID(cert *Certificate, baseRandom []byte) ([]byte, error)
}

// AuditInterface defines the interface for audit operations
type AuditInterface interface {
	// DecryptAuditToken decrypts an audit token to recover the certificate
	// Uses auditor's private key to decrypt the token
	DecryptAuditToken(auditorSK []byte, auditToken []byte) (*Certificate, []byte, error)

	// QueryOriginalID queries the original user ID from a certificate
	// Looks up the certificate in the publisher's database
	QueryOriginalID(cert *Certificate) (string, error)

	// LogAuditActivity records an audit activity in the audit log
	LogAuditActivity(log *AuditLog) error

	// GetAuditLogs retrieves audit logs with optional filtering
	GetAuditLogs(auditorID string, startTime, endTime *time.Time) ([]*AuditLog, error)
}

// StorageInterface defines the interface for data storage operations
type StorageInterface interface {
	// Store saves data with a given key
	Store(key string, data []byte) error

	// Retrieve gets data by key
	Retrieve(key string) ([]byte, error)

	// Delete removes data by key
	Delete(key string) error

	// Exists checks if a key exists in storage
	Exists(key string) bool

	// List returns all keys with optional prefix filter
	List(prefix string) ([]string, error)
}

// CryptoInterface defines the interface for cryptographic operations
type CryptoInterface interface {
	// Hash computes a cryptographic hash of the input
	Hash(data []byte) ([]byte, error)

	// Sign creates a digital signature
	Sign(privateKey []byte, message []byte) ([]byte, error)

	// Verify verifies a digital signature
	Verify(publicKey []byte, message []byte, signature []byte) bool

	// Encrypt encrypts data with a public key
	Encrypt(publicKey []byte, plaintext []byte, randomness []byte) ([]byte, error)

	// Decrypt decrypts data with a private key
	Decrypt(privateKey []byte, ciphertext []byte) ([]byte, error)

	// GenerateRandomBytes generates cryptographically secure random bytes
	GenerateRandomBytes(length int) ([]byte, error)
}

// ZKProofInterface defines the interface for zero-knowledge proof operations
type ZKProofInterface interface {
	// CompileCircuit compiles the zkA3 circuit for proof generation
	CompileCircuit(params *SystemParams) error

	// GenerateProof creates a zero-knowledge proof
	GenerateProof(witness *ProofInputs, publicInputs []byte) (*ZKProof, error)

	// VerifyProof verifies a zero-knowledge proof
	VerifyProof(proof *ZKProof, publicInputs []byte) bool

	// GetCircuitInfo returns information about the compiled circuit
	GetCircuitInfo() (map[string]interface{}, error)
}
