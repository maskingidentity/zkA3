package crypto

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/hash"
)

// MiMCHash computes MiMC hash of the input data
// This ensures compatibility with the gnark ZK circuit
func MiMCHash(data ...[]byte) []byte {
	// Create MiMC hasher for BN254 field
	hasher := hash.MIMC_BN254.New()

	// Write all data to hasher
	for _, d := range data {
		hasher.Write(d)
	}

	// Get hash result
	hashResult := hasher.Sum(nil)

	// Convert to field element and back to ensure proper field arithmetic
	fieldModulus := ecc.BN254.ScalarField()
	hashBigInt := new(big.Int).SetBytes(hashResult)
	hashBigInt.Mod(hashBigInt, fieldModulus)

	// Convert back to 32-byte array
	result := make([]byte, 32)
	hashBigInt.FillBytes(result)

	return result
}

// MiMCHashSingle computes MiMC hash of a single input
func MiMCHashSingle(data []byte) []byte {
	return MiMCHash(data)
}

// MiMCHashTwo computes MiMC hash of two inputs concatenated
func MiMCHashTwo(data1, data2 []byte) []byte {
	return MiMCHash(data1, data2)
}

// MiMCHashMultiple computes MiMC hash of multiple inputs
func MiMCHashMultiple(inputs ...[]byte) []byte {
	return MiMCHash(inputs...)
}
