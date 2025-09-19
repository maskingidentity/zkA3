package types

import (
	"time"
)

// TimeFromUnix creates a time.Time from Unix timestamp
func TimeFromUnix(unix int64) time.Time {
	return time.Unix(unix, 0)
}

// TimeFromUnixNano creates a time.Time from Unix nanosecond timestamp
func TimeFromUnixNano(unixNano int64) time.Time {
	return time.Unix(0, unixNano)
}

// SystemParams represents the system parameters for zkA3
type SystemParams struct {
	CRS          []byte        // Common Reference String
	PublicParams *PublicParams // Cryptographic parameters
}

// PublicParams represents public cryptographic parameters
type PublicParams struct {
	SecurityLevel int    // Security parameter in bits
	CurveType     string // Elliptic curve type (e.g., "BN254")
}

// KeyPair represents a cryptographic key pair
type KeyPair struct {
	PublicKey  []byte // Public key bytes
	PrivateKey []byte // Private key bytes
}

// Certificate represents a digital certificate for user identity
type Certificate struct {
	UserID    string    // User identifier
	Signature []byte    // Digital signature by publisher
	Timestamp time.Time // Certificate issuance time
	Nonce     []byte    // Random nonce for uniqueness
}

// AnonymousToken represents the anonymous token for cross-chain identity
type AnonymousToken struct {
	BaseID     []byte // Cross-chain identifier: H(cert||r_base)
	AuditToken []byte // Encrypted audit token: Enc(pk_aud, cert||baseid)
}

// ZKProof represents a zero-knowledge proof
type ZKProof struct {
	Proof        []byte // The actual proof bytes
	PublicInputs []byte // Public inputs to the circuit
}

// AuditLog represents an audit activity log entry
type AuditLog struct {
	Timestamp time.Time // When the audit occurred
	Activity  string    // Description of audit activity
	UserID    string    // User being audited (if applicable)
	AuditorID string    // Auditor performing the action
	Success   bool      // Whether the audit was successful
	Details   string    // Additional details about the audit
}

// ProofInputs represents the inputs needed for proof generation
type ProofInputs struct {
	Certificate *Certificate // User certificate
	BaseRandom  []byte       // Random value for BaseID generation
	PublisherPK []byte       // Publisher public key
	AuditorPK   []byte       // Auditor public key
	EncRandom   []byte       // Random value for encryption
}

// VerificationInputs represents the inputs needed for proof verification
type VerificationInputs struct {
	Token       *AnonymousToken // Anonymous token to verify
	Proof       *ZKProof        // Zero-knowledge proof
	PublisherPK []byte          // Publisher public key
	AuditorPK   []byte          // Auditor public key
}
