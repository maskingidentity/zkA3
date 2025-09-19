package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"sync"
	"time"

	"zka3-implementation/internal/types"
)

// CertificateStore manages certificate storage with thread safety
type CertificateStore struct {
	certificates map[string]*types.Certificate
	mutex        sync.RWMutex
}

// NewCertificateStore creates a new certificate store
func NewCertificateStore() *CertificateStore {
	return &CertificateStore{
		certificates: make(map[string]*types.Certificate),
	}
}

// StoreCertificate stores a certificate for a user ID
func (cs *CertificateStore) StoreCertificate(userID string, cert *types.Certificate) error {
	if userID == "" {
		return types.NewError(types.ErrInvalidParams, "userID cannot be empty")
	}
	if cert == nil {
		return types.NewError(types.ErrInvalidParams, "certificate cannot be nil")
	}

	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	cs.certificates[userID] = cert
	return nil
}

// GetCertificate retrieves a certificate by user ID
func (cs *CertificateStore) GetCertificate(userID string) (*types.Certificate, error) {
	if userID == "" {
		return nil, types.NewError(types.ErrInvalidParams, "userID cannot be empty")
	}

	cs.mutex.RLock()
	defer cs.mutex.RUnlock()

	cert, exists := cs.certificates[userID]
	if !exists {
		return nil, types.NewError(types.ErrCertificateNotFound, fmt.Sprintf("certificate not found for user: %s", userID))
	}
	return cert, nil
}

// ListCertificates returns all stored certificates
func (cs *CertificateStore) ListCertificates() (map[string]*types.Certificate, error) {
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()

	// Create a copy to avoid race conditions
	result := make(map[string]*types.Certificate)
	for k, v := range cs.certificates {
		result[k] = v
	}
	return result, nil
}

// CertificateManager handles certificate operations
type CertificateManager struct {
	store *CertificateStore
}

// NewCertificateManager creates a new certificate manager
func NewCertificateManager() *CertificateManager {
	return &CertificateManager{
		store: NewCertificateStore(),
	}
}

// IssueCertificate creates a digital certificate for a user ID using ECDSA signature
func (cm *CertificateManager) IssueCertificate(publisherSK []byte, userID string) (*types.Certificate, error) {
	if len(publisherSK) == 0 {
		return nil, types.NewError(types.ErrInvalidKey, "publisher private key cannot be empty")
	}
	if userID == "" {
		return nil, types.NewError(types.ErrInvalidParams, "userID cannot be empty")
	}

	// Parse the private key
	privateKey, err := parsePrivateKey(publisherSK)
	if err != nil {
		return nil, types.NewError(types.ErrInvalidKey, fmt.Sprintf("failed to parse private key: %v", err))
	}

	// Generate a random nonce for uniqueness
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, types.NewError(types.ErrRandomGeneration, fmt.Sprintf("failed to generate nonce: %v", err))
	}

	// Create certificate with current timestamp
	timestamp := time.Now()

	// Create message to sign: userID + timestamp + nonce
	message := createSigningMessage(userID, timestamp, nonce)

	// Sign the message using ECDSA
	signature, err := signMessage(privateKey, message)
	if err != nil {
		return nil, types.NewError(types.ErrCertificateGeneration, fmt.Sprintf("failed to sign certificate: %v", err))
	}

	// Create the certificate
	cert := &types.Certificate{
		UserID:    userID,
		Signature: signature,
		Timestamp: timestamp,
		Nonce:     nonce,
	}

	// Store the certificate
	if err := cm.store.StoreCertificate(userID, cert); err != nil {
		return nil, types.NewError(types.ErrStorageError, fmt.Sprintf("failed to store certificate: %v", err))
	}

	return cert, nil
}

// VerifyCertificate verifies the validity of a certificate using ECDSA signature verification
func (cm *CertificateManager) VerifyCertificate(publisherPK []byte, userID string, cert *types.Certificate) bool {
	if len(publisherPK) == 0 || userID == "" || cert == nil {
		return false
	}

	// Check if the certificate is for the correct user
	if cert.UserID != userID {
		return false
	}

	// Parse the public key
	publicKey, err := parsePublicKey(publisherPK)
	if err != nil {
		return false
	}

	// Recreate the message that was signed
	message := createSigningMessage(cert.UserID, cert.Timestamp, cert.Nonce)

	// Verify the signature
	return verifySignature(publicKey, message, cert.Signature)
}

// StoreCertificate stores a certificate in the store
func (cm *CertificateManager) StoreCertificate(userID string, cert *types.Certificate) error {
	return cm.store.StoreCertificate(userID, cert)
}

// GetCertificate retrieves a certificate by user ID
func (cm *CertificateManager) GetCertificate(userID string) (*types.Certificate, error) {
	return cm.store.GetCertificate(userID)
}

// ListCertificates returns all stored certificates
func (cm *CertificateManager) ListCertificates() (map[string]*types.Certificate, error) {
	return cm.store.ListCertificates()
}

// Helper functions for ECDSA operations

// parsePrivateKey parses a private key from bytes (assuming secp256k1)
func parsePrivateKey(keyBytes []byte) (*ecdsa.PrivateKey, error) {
	if len(keyBytes) != 32 {
		return nil, fmt.Errorf("invalid private key length: expected 32 bytes, got %d", len(keyBytes))
	}

	curve := elliptic.P256() // Using P256 for compatibility
	d := new(big.Int).SetBytes(keyBytes)

	// Validate that the private key is in the valid range
	if d.Cmp(curve.Params().N) >= 0 {
		return nil, fmt.Errorf("private key is out of range")
	}

	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
		},
		D: d,
	}

	// Calculate the public key
	priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(keyBytes)

	return priv, nil
}

// parsePublicKey parses a public key from bytes (uncompressed format)
func parsePublicKey(keyBytes []byte) (*ecdsa.PublicKey, error) {
	if len(keyBytes) != 65 {
		return nil, fmt.Errorf("invalid public key length: expected 65 bytes, got %d", len(keyBytes))
	}

	if keyBytes[0] != 0x04 {
		return nil, fmt.Errorf("invalid public key format: expected uncompressed format")
	}

	curve := elliptic.P256()
	x := new(big.Int).SetBytes(keyBytes[1:33])
	y := new(big.Int).SetBytes(keyBytes[33:65])

	// Validate that the point is on the curve
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("public key point is not on curve")
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

// createSigningMessage creates the message to be signed for a certificate
func createSigningMessage(userID string, timestamp time.Time, nonce []byte) []byte {
	// Create a deterministic message: userID + timestamp + nonce
	message := []byte(userID)

	// Add timestamp as 8 bytes
	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, uint64(timestamp.Unix()))
	message = append(message, timestampBytes...)

	// Add nonce
	message = append(message, nonce...)

	// Hash the message for signing
	hash := sha256.Sum256(message)
	return hash[:]
}

// signMessage signs a message using ECDSA
func signMessage(privateKey *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, message)
	if err != nil {
		return nil, err
	}

	// Encode signature as r || s (64 bytes total)
	signature := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()

	// Pad with zeros if needed
	copy(signature[32-len(rBytes):32], rBytes)
	copy(signature[64-len(sBytes):64], sBytes)

	return signature, nil
}

// verifySignature verifies an ECDSA signature
func verifySignature(publicKey *ecdsa.PublicKey, message []byte, signature []byte) bool {
	if len(signature) != 64 {
		return false
	}

	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])

	return ecdsa.Verify(publicKey, message, r, s)
}
