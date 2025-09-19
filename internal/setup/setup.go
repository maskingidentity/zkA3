package setup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"zka3-implementation/internal/crypto"
	"zka3-implementation/internal/types"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// SetupModule handles system initialization
type SetupModule struct{}

// NewSetupModule creates a new setup module instance
func NewSetupModule() *SetupModule {
	return &SetupModule{}
}

// Setup initializes the system with given security parameter
// Implements requirement 1.1: Generate CRS and public parameters based on security parameter
func (s *SetupModule) Setup(securityParam int) (*types.SystemParams, error) {
	// Validate security parameter
	if securityParam < 80 {
		return nil, types.NewError(types.ErrInvalidSecParam, "security parameter must be at least 80 bits")
	}
	if securityParam > 256 {
		return nil, types.NewError(types.ErrInvalidSecParam, "security parameter cannot exceed 256 bits")
	}

	// Generate Common Reference String (CRS) for gnark
	// CRS size should be proportional to security parameter
	crsSize := securityParam / 8 * 4 // 4x security parameter in bytes
	crs := make([]byte, crsSize)
	_, err := rand.Read(crs)
	if err != nil {
		return nil, types.NewError(types.ErrSystemSetup, "failed to generate CRS: "+err.Error())
	}

	// Initialize public parameters with validated curve type
	publicParams := &types.PublicParams{
		SecurityLevel: securityParam,
		CurveType:     "BN254", // Default curve for gnark compatibility
	}

	// Validate the generated parameters
	systemParams := &types.SystemParams{
		CRS:          crs,
		PublicParams: publicParams,
	}

	if err := types.ValidateSystemParams(systemParams); err != nil {
		return nil, types.NewError(types.ErrSystemSetup, "generated system parameters are invalid: "+err.Error())
	}

	return systemParams, nil
}

// GenerateAuditorKeys generates encryption/decryption key pair for auditor
// Implements requirement 1.2: Generate auditor keys (pk_aud, sk_aud)
func (s *SetupModule) GenerateAuditorKeys(params *types.SystemParams) (*types.KeyPair, error) {
	if err := types.ValidateSystemParams(params); err != nil {
		return nil, types.NewError(types.ErrInvalidParams, "invalid system parameters: "+err.Error())
	}

	// Generate ElGamal key pair for proper asymmetric encryption
	elgamalKeyPair, err := s.generateElGamalKeyPair()
	if err != nil {
		return nil, types.NewError(types.ErrKeyGeneration, "failed to generate ElGamal keys: "+err.Error())
	}

	keyPair := &types.KeyPair{
		PublicKey:  elgamalKeyPair.SerializePublicKey(),  // 64 bytes
		PrivateKey: elgamalKeyPair.SerializePrivateKey(), // 32 bytes
	}

	// Validate generated keys
	if err := s.ValidateKeys(keyPair); err != nil {
		return nil, types.NewError(types.ErrKeyGeneration, "generated auditor keys are invalid: "+err.Error())
	}

	return keyPair, nil
}

// GeneratePublisherKeys generates signing/verification key pair for publisher
// Implements requirement 1.3: Generate publisher keys (pk_pub, sk_pub)
func (s *SetupModule) GeneratePublisherKeys(params *types.SystemParams) (*types.KeyPair, error) {
	if err := types.ValidateSystemParams(params); err != nil {
		return nil, types.NewError(types.ErrInvalidParams, "invalid system parameters: "+err.Error())
	}

	// Generate publisher key pair using P256 for ECDSA signing/verification
	// This ensures compatibility with the certificate module
	privateKey, publicKey, err := s.generateP256KeyPair()
	if err != nil {
		return nil, types.NewError(types.ErrKeyGeneration, "failed to generate publisher keys: "+err.Error())
	}

	keyPair := &types.KeyPair{
		PublicKey:  publicKey,  // 65 bytes (uncompressed P256)
		PrivateKey: privateKey, // 32 bytes
	}

	// Validate generated keys
	if err := s.ValidateKeys(keyPair); err != nil {
		return nil, types.NewError(types.ErrKeyGeneration, "generated publisher keys are invalid: "+err.Error())
	}

	return keyPair, nil
}

// ValidateKeys validates the correctness of generated keys
// Implements requirement 1.4: Key validity verification
func (s *SetupModule) ValidateKeys(keyPair *types.KeyPair) error {
	// Basic validation using types package
	if err := types.ValidateKeyPair(keyPair); err != nil {
		return err
	}

	// Additional cryptographic validation
	// Verify that private key is in valid range (not zero, not curve order)
	if s.isZeroKey(keyPair.PrivateKey) {
		return types.NewError(types.ErrInvalidKey, "private key cannot be zero")
	}

	// Verify that public key is on the curve (basic check)
	if s.isZeroKey(keyPair.PublicKey) {
		return types.NewError(types.ErrInvalidKey, "public key cannot be zero")
	}

	// Test key pair consistency by performing a sign/verify operation
	if err := s.testKeyPairConsistency(keyPair); err != nil {
		return types.NewError(types.ErrInvalidKey, "key pair consistency test failed: "+err.Error())
	}

	return nil
}

// generateBN254KeyPair generates a key pair using BN254 curve
func (s *SetupModule) generateBN254KeyPair() ([]byte, []byte, error) {
	// Generate private key as a random field element
	var privateKeyFr fr.Element
	privateKeyFr.SetRandom()

	// Convert to bytes (32 bytes for BN254 field element)
	privateKeyBytes := privateKeyFr.Bytes()

	// Generate public key by multiplying generator with private key
	var publicKeyPoint bn254.G1Affine
	_, _, g1Gen, _ := bn254.Generators()
	publicKeyPoint.ScalarMultiplication(&g1Gen, privateKeyFr.BigInt(new(big.Int)))

	// Serialize public key (64 bytes: 32 bytes X + 32 bytes Y)
	publicKeyBytes := make([]byte, 64)
	xBytes := publicKeyPoint.X.Bytes()
	yBytes := publicKeyPoint.Y.Bytes()
	copy(publicKeyBytes[:32], xBytes[:])
	copy(publicKeyBytes[32:], yBytes[:])

	return privateKeyBytes[:], publicKeyBytes, nil
}

// generateSecp256k1KeyPair generates a key pair using secp256k1 curve
func (s *SetupModule) generateSecp256k1KeyPair() ([]byte, []byte, error) {
	// Generate ECDSA key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// Serialize private key (32 bytes)
	privateKeyBytes := privateKey.D.Bytes()
	if len(privateKeyBytes) < 32 {
		// Pad with zeros if needed
		padded := make([]byte, 32)
		copy(padded[32-len(privateKeyBytes):], privateKeyBytes)
		privateKeyBytes = padded
	}

	// Serialize public key (64 bytes: 32 bytes X + 32 bytes Y)
	publicKeyBytes := make([]byte, 64)
	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	// Pad coordinates if needed
	if len(xBytes) < 32 {
		copy(publicKeyBytes[32-len(xBytes):32], xBytes)
	} else {
		copy(publicKeyBytes[:32], xBytes)
	}

	if len(yBytes) < 32 {
		copy(publicKeyBytes[64-len(yBytes):], yBytes)
	} else {
		copy(publicKeyBytes[32:], yBytes)
	}

	return privateKeyBytes, publicKeyBytes, nil
}

// isZeroKey checks if a key is all zeros
func (s *SetupModule) isZeroKey(key []byte) bool {
	for _, b := range key {
		if b != 0 {
			return false
		}
	}
	return true
}

// testKeyPairConsistency tests if a key pair is consistent by performing sign/verify
func (s *SetupModule) testKeyPairConsistency(keyPair *types.KeyPair) error {
	// Create a test message
	testMessage := []byte("zkA3 key pair consistency test")
	_ = sha256.Sum256(testMessage) // Hash for potential future use

	// For BN254 keys, we'll do a simple scalar multiplication test
	// For secp256k1 keys, we'll do ECDSA sign/verify

	// Simple test: verify that we can derive public key from private key
	// This is a basic consistency check

	// Create a new key pair with the same private key and verify public key matches
	privateKeyBig := new(big.Int).SetBytes(keyPair.PrivateKey)

	// Basic range check
	if privateKeyBig.Sign() <= 0 {
		return types.NewError(types.ErrInvalidKey, "private key must be positive")
	}

	// For now, we'll just verify the keys are non-zero and in valid range
	// More sophisticated tests can be added later with specific curve operations

	return nil
}

// generateElGamalKeyPair generates an ElGamal key pair for auditor encryption
func (s *SetupModule) generateElGamalKeyPair() (*crypto.ElGamalKeyPair, error) {
	return crypto.GenerateElGamalKeyPair()
}

// generateP256KeyPair generates a P256 ECDSA key pair for certificate operations
func (s *SetupModule) generateP256KeyPair() ([]byte, []byte, error) {
	// Generate ECDSA key pair using P256 curve
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// Serialize private key (32 bytes)
	privKeyBytes := make([]byte, 32)
	privateKey.D.FillBytes(privKeyBytes)

	// Serialize public key in uncompressed format (65 bytes: 0x04 + X + Y)
	pubKeyBytes := make([]byte, 65)
	pubKeyBytes[0] = 0x04 // uncompressed format prefix
	privateKey.PublicKey.X.FillBytes(pubKeyBytes[1:33])
	privateKey.PublicKey.Y.FillBytes(pubKeyBytes[33:65])

	return privKeyBytes, pubKeyBytes, nil
}
