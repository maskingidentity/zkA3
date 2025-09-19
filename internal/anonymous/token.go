package anonymous

import (
	"encoding/binary"
	"fmt"

	"zka3-implementation/internal/crypto"
	"zka3-implementation/internal/types"
)

// TokenGenerator handles anonymous token generation
type TokenGenerator struct{}

// NewTokenGenerator creates a new token generator
func NewTokenGenerator() *TokenGenerator {
	return &TokenGenerator{}
}

// GenerateAnonymousToken creates an anonymous token from certificate
// Implements requirements 3.1, 3.2, 3.3: BaseID = H(cert||r_base), AuditToken = Enc(pk_aud, cert||baseid)
func (tg *TokenGenerator) GenerateAnonymousToken(cert *types.Certificate, baseRandom []byte, auditorPK []byte) (*types.AnonymousToken, error) {
	if cert == nil {
		return nil, types.NewError(types.ErrInvalidParams, "certificate cannot be nil")
	}
	if len(baseRandom) == 0 {
		return nil, types.NewError(types.ErrInvalidParams, "baseRandom cannot be empty")
	}
	if len(auditorPK) == 0 {
		return nil, types.NewError(types.ErrInvalidParams, "auditorPK cannot be empty")
	}

	// Step 1: Compute BaseID = H(cert||r_base)
	baseID, err := tg.ComputeBaseID(cert, baseRandom)
	if err != nil {
		return nil, types.NewError(types.ErrTokenGeneration, fmt.Sprintf("failed to compute BaseID: %v", err))
	}

	// Step 2: Create audit token payload: cert||baseid
	auditPayload, err := tg.createAuditPayload(cert, baseID)
	if err != nil {
		return nil, types.NewError(types.ErrTokenGeneration, fmt.Sprintf("failed to create audit payload: %v", err))
	}

	// Step 3: Encrypt audit payload: Enc(pk_aud, cert||baseid)
	auditToken, err := tg.encryptAuditToken(auditorPK, auditPayload)
	if err != nil {
		return nil, types.NewError(types.ErrEncryptionFailed, fmt.Sprintf("failed to encrypt audit token: %v", err))
	}

	return &types.AnonymousToken{
		BaseID:     baseID,
		AuditToken: auditToken,
	}, nil
}

// ComputeBaseID computes the deterministic cross-chain identifier
// Implements requirement 3.1: BaseID = H(cert||r_base)
func (tg *TokenGenerator) ComputeBaseID(cert *types.Certificate, baseRandom []byte) ([]byte, error) {
	if cert == nil {
		return nil, types.NewError(types.ErrInvalidParams, "certificate cannot be nil")
	}
	if len(baseRandom) == 0 {
		return nil, types.NewError(types.ErrInvalidParams, "baseRandom cannot be empty")
	}

	// Serialize certificate for hashing
	certBytes, err := tg.serializeCertificate(cert)
	if err != nil {
		return nil, types.NewError(types.ErrInvalidBaseID, fmt.Sprintf("failed to serialize certificate: %v", err))
	}

	// Compute BaseID = MiMC(cert||r_base) for ZK circuit compatibility
	baseID := crypto.MiMCHashTwo(certBytes, baseRandom)
	return baseID, nil
}

// serializeCertificate converts a certificate to bytes for hashing
func (tg *TokenGenerator) serializeCertificate(cert *types.Certificate) ([]byte, error) {
	var result []byte

	// Add UserID
	userIDBytes := []byte(cert.UserID)
	userIDLen := make([]byte, 4)
	binary.BigEndian.PutUint32(userIDLen, uint32(len(userIDBytes)))
	result = append(result, userIDLen...)
	result = append(result, userIDBytes...)

	// Add Signature
	sigLen := make([]byte, 4)
	binary.BigEndian.PutUint32(sigLen, uint32(len(cert.Signature)))
	result = append(result, sigLen...)
	result = append(result, cert.Signature...)

	// Add Timestamp (Unix timestamp with nanoseconds as 8 bytes)
	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, uint64(cert.Timestamp.UnixNano()))
	result = append(result, timestampBytes...)

	// Add Nonce
	nonceLen := make([]byte, 4)
	binary.BigEndian.PutUint32(nonceLen, uint32(len(cert.Nonce)))
	result = append(result, nonceLen...)
	result = append(result, cert.Nonce...)

	return result, nil
}

// createAuditPayload creates the payload for audit token: cert||baseid
func (tg *TokenGenerator) createAuditPayload(cert *types.Certificate, baseID []byte) ([]byte, error) {
	// Serialize certificate
	certBytes, err := tg.serializeCertificate(cert)
	if err != nil {
		return nil, err
	}

	// Create payload: cert || baseid
	payload := append(certBytes, baseID...)
	return payload, nil
}

// encryptAuditToken encrypts the audit payload using ElGamal encryption
// Implements requirement 3.2: Enc(pk_aud, cert||baseid)
// Uses proper asymmetric encryption with ElGamal
func (tg *TokenGenerator) encryptAuditToken(auditorPK []byte, payload []byte) ([]byte, error) {
	if len(auditorPK) != 64 {
		return nil, fmt.Errorf("auditor public key must be 64 bytes, got %d", len(auditorPK))
	}

	// Use ElGamal encryption for proper asymmetric encryption
	ciphertext, err := crypto.ElGamalEncrypt(auditorPK, payload)
	if err != nil {
		return nil, fmt.Errorf("ElGamal encryption failed: %v", err)
	}

	return ciphertext, nil
}

// DecryptAuditToken decrypts an audit token to recover the certificate and BaseID
// This is used by the audit module
func (tg *TokenGenerator) DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error) {
	if len(auditorSK) != 32 {
		return nil, nil, types.NewError(types.ErrInvalidKey, "auditor private key must be 32 bytes")
	}
	if len(auditToken) == 0 {
		return nil, nil, types.NewError(types.ErrInvalidAuditToken, "audit token cannot be empty")
	}

	// Use ElGamal decryption for proper asymmetric decryption
	payload, err := crypto.ElGamalDecrypt(auditorSK, auditToken)
	if err != nil {
		return nil, nil, types.NewError(types.ErrDecryptionFailed, fmt.Sprintf("failed to decrypt audit token: %v", err))
	}

	// Parse the payload to extract certificate and BaseID
	cert, baseID, err := tg.parseAuditPayload(payload)
	if err != nil {
		return nil, nil, types.NewError(types.ErrInvalidAuditToken, fmt.Sprintf("failed to parse audit payload: %v", err))
	}

	return cert, baseID, nil
}

// parseAuditPayload parses the decrypted audit payload to extract certificate and BaseID
func (tg *TokenGenerator) parseAuditPayload(payload []byte) (*types.Certificate, []byte, error) {
	if len(payload) < 32 { // At minimum need BaseID (32 bytes)
		return nil, nil, fmt.Errorf("payload too short")
	}

	// The BaseID is the last 32 bytes
	baseID := payload[len(payload)-32:]
	certBytes := payload[:len(payload)-32]

	// Deserialize certificate
	cert, err := tg.deserializeCertificate(certBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to deserialize certificate: %v", err)
	}

	return cert, baseID, nil
}

// deserializeCertificate converts bytes back to a certificate
func (tg *TokenGenerator) deserializeCertificate(data []byte) (*types.Certificate, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("data too short for UserID length")
	}

	offset := 0

	// Read UserID
	userIDLen := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	if offset+int(userIDLen) > len(data) {
		return nil, fmt.Errorf("data too short for UserID")
	}
	userID := string(data[offset : offset+int(userIDLen)])
	offset += int(userIDLen)

	// Read Signature
	if offset+4 > len(data) {
		return nil, fmt.Errorf("data too short for signature length")
	}
	sigLen := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	if offset+int(sigLen) > len(data) {
		return nil, fmt.Errorf("data too short for signature")
	}
	signature := make([]byte, sigLen)
	copy(signature, data[offset:offset+int(sigLen)])
	offset += int(sigLen)

	// Read Timestamp
	if offset+8 > len(data) {
		return nil, fmt.Errorf("data too short for timestamp")
	}
	timestampUnix := binary.BigEndian.Uint64(data[offset : offset+8])
	offset += 8

	// Read Nonce
	if offset+4 > len(data) {
		return nil, fmt.Errorf("data too short for nonce length")
	}
	nonceLen := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	if offset+int(nonceLen) > len(data) {
		return nil, fmt.Errorf("data too short for nonce")
	}
	nonce := make([]byte, nonceLen)
	copy(nonce, data[offset:offset+int(nonceLen)])

	return &types.Certificate{
		UserID:    userID,
		Signature: signature,
		Timestamp: types.TimeFromUnixNano(int64(timestampUnix)),
		Nonce:     nonce,
	}, nil
}
