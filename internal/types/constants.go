package types

import "time"

// System constants
const (
	// Default security parameters
	DefaultSecurityLevel = 128
	DefaultCurveType     = "BN254"

	// Key sizes (in bytes)
	PrivateKeySize = 32
	PublicKeySize  = 64
	HashSize       = 32
	NonceSize      = 16

	// Certificate validity
	DefaultCertificateValidity = 365 * 24 * time.Hour // 1 year

	// Storage prefixes for different data types
	CertificatePrefix = "cert:"
	AuditLogPrefix    = "audit:"
	KeyPairPrefix     = "key:"
	ProofPrefix       = "proof:"

	// Cryptographic algorithm identifiers
	HashAlgorithm       = "SHA256"
	SignatureAlgorithm  = "ECDSA"
	EncryptionAlgorithm = "ElGamal"
	ProofSystem         = "Groth16"

	// Maximum sizes for security
	MaxUserIDLength    = 256
	MaxCertificateSize = 1024
	MaxProofSize       = 2048
	MaxAuditLogSize    = 4096
)

// CurveType represents supported elliptic curves
type CurveType string

const (
	BN254     CurveType = "BN254"
	BLS12381  CurveType = "BLS12-381"
	Secp256k1 CurveType = "secp256k1"
)

// ProofSystemType represents supported proof systems
type ProofSystemType string

const (
	Groth16 ProofSystemType = "Groth16"
	PLONK   ProofSystemType = "PLONK"
)

// AuditActivityType represents different types of audit activities
type AuditActivityType string

const (
	AuditTokenDecryption AuditActivityType = "token_decryption"
	AuditUserLookup      AuditActivityType = "user_lookup"
	AuditLogAccess       AuditActivityType = "log_access"
	AuditSystemAccess    AuditActivityType = "system_access"
)

// SystemStatus represents the current status of the zkA3 system
type SystemStatus struct {
	Initialized     bool      // Whether the system has been initialized
	SetupComplete   bool      // Whether setup phase is complete
	KeysGenerated   bool      // Whether keys have been generated
	CircuitCompiled bool      // Whether ZK circuit is compiled
	LastActivity    time.Time // Last system activity timestamp
	ActiveSessions  int       // Number of active sessions
}

// Configuration represents system configuration parameters
type Configuration struct {
	SecurityLevel       int             // Security parameter in bits
	CurveType           CurveType       // Elliptic curve to use
	ProofSystem         ProofSystemType // Proof system to use
	StoragePath         string          // Path for data storage
	LogLevel            string          // Logging level
	EnableAuditLog      bool            // Whether to enable audit logging
	CertificateValidity time.Duration   // Certificate validity period
	MaxConcurrentProofs int             // Maximum concurrent proof generations
}

// DefaultConfiguration returns a default system configuration
func DefaultConfiguration() *Configuration {
	return &Configuration{
		SecurityLevel:       DefaultSecurityLevel,
		CurveType:           BN254,
		ProofSystem:         Groth16,
		StoragePath:         "./data",
		LogLevel:            "INFO",
		EnableAuditLog:      true,
		CertificateValidity: DefaultCertificateValidity,
		MaxConcurrentProofs: 4,
	}
}
