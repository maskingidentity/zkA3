package crypto

import (
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// ElGamalKeyPair represents an ElGamal key pair
type ElGamalKeyPair struct {
	PrivateKey *big.Int        // Private key (scalar)
	PublicKey  *bn254.G1Affine // Public key (group element)
}

// ElGamalCiphertext represents an ElGamal ciphertext
type ElGamalCiphertext struct {
	C1 *bn254.G1Affine // g^r
	C2 []byte          // Encrypted message
}

// GenerateElGamalKeyPair generates a new ElGamal key pair
func GenerateElGamalKeyPair() (*ElGamalKeyPair, error) {
	// Generate random private key
	var privateKeyFr fr.Element
	privateKeyFr.SetRandom()
	privateKey := privateKeyFr.BigInt(new(big.Int))

	// Generate public key: g^privateKey
	_, _, generator, _ := bn254.Generators()
	var publicKey bn254.G1Affine
	publicKey.ScalarMultiplication(&generator, privateKey)

	return &ElGamalKeyPair{
		PrivateKey: privateKey,
		PublicKey:  &publicKey,
	}, nil
}

// SerializePublicKey serializes the public key to bytes
func (kp *ElGamalKeyPair) SerializePublicKey() []byte {
	// Serialize G1 point (64 bytes: 32 bytes X + 32 bytes Y)
	publicKeyBytes := make([]byte, 64)
	xBytes := kp.PublicKey.X.Bytes()
	yBytes := kp.PublicKey.Y.Bytes()
	copy(publicKeyBytes[:32], xBytes[:])
	copy(publicKeyBytes[32:], yBytes[:])
	return publicKeyBytes
}

// SerializePrivateKey serializes the private key to bytes
func (kp *ElGamalKeyPair) SerializePrivateKey() []byte {
	// Serialize private key (32 bytes)
	privateKeyBytes := make([]byte, 32)
	kp.PrivateKey.FillBytes(privateKeyBytes)
	return privateKeyBytes
}

// DeserializePublicKey deserializes bytes to public key
func DeserializePublicKey(data []byte) (*bn254.G1Affine, error) {
	if len(data) != 64 {
		return nil, fmt.Errorf("invalid public key length: expected 64 bytes, got %d", len(data))
	}

	var publicKey bn254.G1Affine
	publicKey.X.SetBytes(data[:32])
	publicKey.Y.SetBytes(data[32:])

	// Verify the point is on the curve
	if !publicKey.IsOnCurve() {
		return nil, fmt.Errorf("public key point is not on curve")
	}

	return &publicKey, nil
}

// DeserializePrivateKey deserializes bytes to private key
func DeserializePrivateKey(data []byte) (*big.Int, error) {
	if len(data) != 32 {
		return nil, fmt.Errorf("invalid private key length: expected 32 bytes, got %d", len(data))
	}

	privateKey := new(big.Int).SetBytes(data)

	// Verify private key is in valid range
	curve := bn254.ID.ScalarField()
	if privateKey.Cmp(curve) >= 0 || privateKey.Sign() <= 0 {
		return nil, fmt.Errorf("private key out of valid range")
	}

	return privateKey, nil
}

// ElGamalEncrypt encrypts a message using ElGamal encryption
func ElGamalEncrypt(publicKeyBytes []byte, message []byte) ([]byte, error) {
	// Deserialize public key
	publicKey, err := DeserializePublicKey(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize public key: %v", err)
	}

	// Generate random r
	var rFr fr.Element
	rFr.SetRandom()
	r := rFr.BigInt(new(big.Int))

	// Compute C1 = g^r
	_, _, generator, _ := bn254.Generators()
	var c1 bn254.G1Affine
	c1.ScalarMultiplication(&generator, r)

	// Compute shared secret: h^r = (publicKey)^r
	var sharedSecret bn254.G1Affine
	sharedSecret.ScalarMultiplication(publicKey, r)

	// Derive encryption key from shared secret
	sharedSecretBytes := make([]byte, 64)
	xBytes := sharedSecret.X.Bytes()
	yBytes := sharedSecret.Y.Bytes()
	copy(sharedSecretBytes[:32], xBytes[:])
	copy(sharedSecretBytes[32:], yBytes[:])

	// Hash shared secret to get encryption key
	hash := sha256.Sum256(sharedSecretBytes)
	encryptionKey := hash[:]

	// Add message authentication
	messageHash := sha256.Sum256(message)

	// Create authenticated message: hash + message
	authenticatedMessage := append(messageHash[:], message...)

	// XOR encrypt the authenticated message
	c2 := make([]byte, len(authenticatedMessage))
	for i := 0; i < len(authenticatedMessage); i++ {
		c2[i] = authenticatedMessage[i] ^ encryptionKey[i%len(encryptionKey)]
	}

	// Serialize ciphertext
	ciphertext := &ElGamalCiphertext{
		C1: &c1,
		C2: c2,
	}

	return serializeCiphertext(ciphertext), nil
}

// ElGamalDecrypt decrypts a ciphertext using ElGamal decryption
func ElGamalDecrypt(privateKeyBytes []byte, ciphertextBytes []byte) ([]byte, error) {
	// Deserialize private key
	privateKey, err := DeserializePrivateKey(privateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize private key: %v", err)
	}

	// Deserialize ciphertext
	ciphertext, err := deserializeCiphertext(ciphertextBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize ciphertext: %v", err)
	}

	// Compute shared secret: C1^privateKey = (g^r)^privateKey = g^(r*privateKey)
	var sharedSecret bn254.G1Affine
	sharedSecret.ScalarMultiplication(ciphertext.C1, privateKey)

	// Derive decryption key from shared secret
	sharedSecretBytes := make([]byte, 64)
	xBytes := sharedSecret.X.Bytes()
	yBytes := sharedSecret.Y.Bytes()
	copy(sharedSecretBytes[:32], xBytes[:])
	copy(sharedSecretBytes[32:], yBytes[:])

	// Hash shared secret to get decryption key
	hash := sha256.Sum256(sharedSecretBytes)
	decryptionKey := hash[:]

	// XOR decrypt the authenticated message
	authenticatedMessage := make([]byte, len(ciphertext.C2))
	for i := 0; i < len(ciphertext.C2); i++ {
		authenticatedMessage[i] = ciphertext.C2[i] ^ decryptionKey[i%len(decryptionKey)]
	}

	// Verify message length
	if len(authenticatedMessage) < 32 {
		return nil, fmt.Errorf("decrypted message too short for authentication")
	}

	// Extract hash and message
	expectedHash := authenticatedMessage[:32]
	message := authenticatedMessage[32:]

	// Verify message integrity
	actualHash := sha256.Sum256(message)
	for i := 0; i < 32; i++ {
		if expectedHash[i] != actualHash[i] {
			return nil, fmt.Errorf("message authentication failed")
		}
	}

	return message, nil
}

// serializeCiphertext serializes ElGamal ciphertext to bytes
func serializeCiphertext(ct *ElGamalCiphertext) []byte {
	// Serialize C1 (64 bytes)
	c1Bytes := make([]byte, 64)
	xBytes := ct.C1.X.Bytes()
	yBytes := ct.C1.Y.Bytes()
	copy(c1Bytes[:32], xBytes[:])
	copy(c1Bytes[32:], yBytes[:])

	// Combine C1 + length of C2 + C2
	result := make([]byte, 64+4+len(ct.C2))
	copy(result[:64], c1Bytes)

	// Store length of C2 as 4 bytes (big endian)
	c2Len := len(ct.C2)
	result[64] = byte(c2Len >> 24)
	result[65] = byte(c2Len >> 16)
	result[66] = byte(c2Len >> 8)
	result[67] = byte(c2Len)

	copy(result[68:], ct.C2)

	return result
}

// deserializeCiphertext deserializes bytes to ElGamal ciphertext
func deserializeCiphertext(data []byte) (*ElGamalCiphertext, error) {
	if len(data) < 68 {
		return nil, fmt.Errorf("ciphertext too short: expected at least 68 bytes, got %d", len(data))
	}

	// Deserialize C1
	var c1 bn254.G1Affine
	c1.X.SetBytes(data[:32])
	c1.Y.SetBytes(data[32:64])

	if !c1.IsOnCurve() {
		return nil, fmt.Errorf("C1 point is not on curve")
	}

	// Get length of C2
	c2Len := int(data[64])<<24 | int(data[65])<<16 | int(data[66])<<8 | int(data[67])

	if len(data) != 68+c2Len {
		return nil, fmt.Errorf("invalid ciphertext length: expected %d bytes, got %d", 68+c2Len, len(data))
	}

	// Extract C2
	c2 := make([]byte, c2Len)
	copy(c2, data[68:])

	return &ElGamalCiphertext{
		C1: &c1,
		C2: c2,
	}, nil
}

// TestElGamalEncryption tests the ElGamal encryption/decryption
func TestElGamalEncryption() error {
	// Generate key pair
	keyPair, err := GenerateElGamalKeyPair()
	if err != nil {
		return fmt.Errorf("key generation failed: %v", err)
	}

	// Test message
	message := []byte("Hello, ElGamal encryption!")

	// Encrypt
	publicKeyBytes := keyPair.SerializePublicKey()
	ciphertext, err := ElGamalEncrypt(publicKeyBytes, message)
	if err != nil {
		return fmt.Errorf("encryption failed: %v", err)
	}

	// Decrypt
	privateKeyBytes := keyPair.SerializePrivateKey()
	decrypted, err := ElGamalDecrypt(privateKeyBytes, ciphertext)
	if err != nil {
		return fmt.Errorf("decryption failed: %v", err)
	}

	// Verify
	if string(decrypted) != string(message) {
		return fmt.Errorf("decryption mismatch: expected %s, got %s", string(message), string(decrypted))
	}

	return nil
}
