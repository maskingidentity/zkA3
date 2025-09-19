package types

import (
	"fmt"
	"time"
)

// ValidateSystemParams validates system parameters
func ValidateSystemParams(params *SystemParams) error {
	if params == nil {
		return NewError(ErrInvalidParams, "system parameters cannot be nil")
	}

	if len(params.CRS) == 0 {
		return NewError(ErrInvalidParams, "CRS cannot be empty")
	}

	if params.PublicParams == nil {
		return NewError(ErrInvalidParams, "public parameters cannot be nil")
	}

	return ValidatePublicParams(params.PublicParams)
}

// ValidatePublicParams validates public parameters
func ValidatePublicParams(params *PublicParams) error {
	if params == nil {
		return NewError(ErrInvalidParams, "public parameters cannot be nil")
	}

	if params.SecurityLevel < 80 {
		return NewError(ErrInvalidSecParam, "security level must be at least 80 bits")
	}

	if params.SecurityLevel > 256 {
		return NewError(ErrInvalidSecParam, "security level cannot exceed 256 bits")
	}

	validCurves := map[string]bool{
		"BN254":     true,
		"BLS12-381": true,
		"secp256k1": true,
	}

	if !validCurves[params.CurveType] {
		return NewError(ErrInvalidParams, fmt.Sprintf("unsupported curve type: %s", params.CurveType))
	}

	return nil
}

// ValidateKeyPair validates a cryptographic key pair
func ValidateKeyPair(keyPair *KeyPair) error {
	if keyPair == nil {
		return NewError(ErrInvalidKey, "key pair cannot be nil")
	}

	if len(keyPair.PrivateKey) == 0 {
		return NewError(ErrInvalidKey, "private key cannot be empty")
	}

	if len(keyPair.PublicKey) == 0 {
		return NewError(ErrInvalidKey, "public key cannot be empty")
	}

	if len(keyPair.PrivateKey) != PrivateKeySize {
		return NewError(ErrInvalidKey, fmt.Sprintf("private key must be %d bytes", PrivateKeySize))
	}

	// Allow both 64 bytes (BN254/ElGamal) and 65 bytes (P256 uncompressed) for public keys
	if len(keyPair.PublicKey) != PublicKeySize && len(keyPair.PublicKey) != 65 {
		return NewError(ErrInvalidKey, fmt.Sprintf("public key must be %d bytes (BN254) or 65 bytes (P256)", PublicKeySize))
	}

	return nil
}

// ValidateCertificate validates a certificate
func ValidateCertificate(cert *Certificate) error {
	if cert == nil {
		return NewError(ErrCertificateInvalid, "certificate cannot be nil")
	}

	if cert.UserID == "" {
		return NewError(ErrCertificateInvalid, "user ID cannot be empty")
	}

	if len(cert.UserID) > MaxUserIDLength {
		return NewError(ErrCertificateInvalid, fmt.Sprintf("user ID cannot exceed %d characters", MaxUserIDLength))
	}

	if len(cert.Signature) == 0 {
		return NewError(ErrCertificateInvalid, "certificate signature cannot be empty")
	}

	if cert.Timestamp.IsZero() {
		return NewError(ErrCertificateInvalid, "certificate timestamp cannot be zero")
	}

	if len(cert.Nonce) != NonceSize {
		return NewError(ErrCertificateInvalid, fmt.Sprintf("certificate nonce must be %d bytes", NonceSize))
	}

	return nil
}

// ValidateAnonymousToken validates an anonymous token
func ValidateAnonymousToken(token *AnonymousToken) error {
	if token == nil {
		return NewError(ErrInvalidToken, "anonymous token cannot be nil")
	}

	if len(token.BaseID) == 0 {
		return NewError(ErrInvalidToken, "BaseID cannot be empty")
	}

	if len(token.BaseID) != HashSize {
		return NewError(ErrInvalidToken, fmt.Sprintf("BaseID must be %d bytes", HashSize))
	}

	if len(token.AuditToken) == 0 {
		return NewError(ErrInvalidToken, "audit token cannot be empty")
	}

	return nil
}

// ValidateZKProof validates a zero-knowledge proof
func ValidateZKProof(proof *ZKProof) error {
	if proof == nil {
		return NewError(ErrInvalidProof, "proof cannot be nil")
	}

	if len(proof.Proof) == 0 {
		return NewError(ErrInvalidProof, "proof bytes cannot be empty")
	}

	if len(proof.Proof) > MaxProofSize {
		return NewError(ErrInvalidProof, fmt.Sprintf("proof size cannot exceed %d bytes", MaxProofSize))
	}

	if len(proof.PublicInputs) == 0 {
		return NewError(ErrInvalidProof, "public inputs cannot be empty")
	}

	return nil
}

// ValidateAuditLog validates an audit log entry
func ValidateAuditLog(log *AuditLog) error {
	if log == nil {
		return NewError(ErrAuditLogFailed, "audit log cannot be nil")
	}

	if log.Timestamp.IsZero() {
		return NewError(ErrAuditLogFailed, "audit log timestamp cannot be zero")
	}

	if log.Activity == "" {
		return NewError(ErrAuditLogFailed, "audit activity cannot be empty")
	}

	if log.AuditorID == "" {
		return NewError(ErrAuditLogFailed, "auditor ID cannot be empty")
	}

	// Validate timestamp is not in the future
	if log.Timestamp.After(time.Now().Add(time.Minute)) {
		return NewError(ErrAuditLogFailed, "audit log timestamp cannot be in the future")
	}

	return nil
}

// ValidateProofInputs validates proof generation inputs
func ValidateProofInputs(inputs *ProofInputs) error {
	if inputs == nil {
		return NewError(ErrInvalidParams, "proof inputs cannot be nil")
	}

	if err := ValidateCertificate(inputs.Certificate); err != nil {
		return err
	}

	if len(inputs.BaseRandom) == 0 {
		return NewError(ErrInvalidParams, "base random cannot be empty")
	}

	if len(inputs.PublisherPK) == 0 {
		return NewError(ErrInvalidParams, "publisher public key cannot be empty")
	}

	if len(inputs.AuditorPK) == 0 {
		return NewError(ErrInvalidParams, "auditor public key cannot be empty")
	}

	if len(inputs.EncRandom) == 0 {
		return NewError(ErrInvalidParams, "encryption random cannot be empty")
	}

	return nil
}

// ValidateVerificationInputs validates proof verification inputs
func ValidateVerificationInputs(inputs *VerificationInputs) error {
	if inputs == nil {
		return NewError(ErrInvalidParams, "verification inputs cannot be nil")
	}

	if err := ValidateAnonymousToken(inputs.Token); err != nil {
		return err
	}

	if err := ValidateZKProof(inputs.Proof); err != nil {
		return err
	}

	if len(inputs.PublisherPK) == 0 {
		return NewError(ErrInvalidParams, "publisher public key cannot be empty")
	}

	if len(inputs.AuditorPK) == 0 {
		return NewError(ErrInvalidParams, "auditor public key cannot be empty")
	}

	return nil
}
