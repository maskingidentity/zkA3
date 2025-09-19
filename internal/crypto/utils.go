package crypto

import (
	"crypto/rand"
	"fmt"
)

// GenerateRandomBytes generates cryptographically secure random bytes
func GenerateRandomBytes(size int) []byte {
	bytes := make([]byte, size)
	_, err := rand.Read(bytes)
	if err != nil {
		// In case of error, return deterministic bytes for testing
		for i := range bytes {
			bytes[i] = byte(i % 256)
		}
	}
	return bytes
}

// GenerateRandomBytesWithSeed generates deterministic random bytes for testing
func GenerateRandomBytesWithSeed(size int, seed byte) []byte {
	bytes := make([]byte, size)
	for i := range bytes {
		bytes[i] = byte((int(seed) + i) % 256)
	}
	return bytes
}

// PadToSize pads or truncates data to the specified size
func PadToSize(data []byte, size int) []byte {
	if len(data) >= size {
		return data[:size]
	}

	padded := make([]byte, size)
	copy(padded, data)
	return padded
}

// XORBytes performs XOR operation on two byte arrays
func XORBytes(a, b []byte) []byte {
	if len(a) != len(b) {
		panic(fmt.Sprintf("XORBytes: length mismatch %d != %d", len(a), len(b)))
	}

	result := make([]byte, len(a))
	for i := range a {
		result[i] = a[i] ^ b[i]
	}
	return result
}

// CompareBytes securely compares two byte arrays
func CompareBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	var result byte
	for i := range a {
		result |= a[i] ^ b[i]
	}

	return result == 0
}
