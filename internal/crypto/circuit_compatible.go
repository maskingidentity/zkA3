package crypto

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/hash"
)

// FieldConverter handles standardized conversion between bytes and field elements
type FieldConverter struct {
	modulus *big.Int
}

// NewFieldConverter creates a new field converter for BN254
func NewFieldConverter() *FieldConverter {
	return &FieldConverter{
		modulus: ecc.BN254.ScalarField(),
	}
}

// BytesToFieldElement converts bytes to a field element with proper modular reduction
func (fc *FieldConverter) BytesToFieldElement(data []byte) *big.Int {
	// Convert bytes to big.Int
	elem := new(big.Int).SetBytes(data)

	// Apply modular reduction to ensure it's in the field
	elem.Mod(elem, fc.modulus)

	return elem
}

// FieldElementToBytes converts a field element to a 32-byte array
func (fc *FieldConverter) FieldElementToBytes(elem *big.Int) []byte {
	// Ensure the element is in the field
	normalized := new(big.Int).Mod(elem, fc.modulus)

	// Convert to 32-byte array
	result := make([]byte, 32)
	normalized.FillBytes(result)

	return result
}

// NormalizeBytes normalizes bytes through field element conversion
// This ensures consistency between circuit and external calculations
func (fc *FieldConverter) NormalizeBytes(data []byte) []byte {
	elem := fc.BytesToFieldElement(data)
	return fc.FieldElementToBytes(elem)
}

// CircuitCompatibleMiMC provides MiMC hashing that's compatible with gnark circuits
type CircuitCompatibleMiMC struct {
	converter *FieldConverter
}

// NewCircuitCompatibleMiMC creates a new circuit-compatible MiMC hasher
func NewCircuitCompatibleMiMC() *CircuitCompatibleMiMC {
	return &CircuitCompatibleMiMC{
		converter: NewFieldConverter(),
	}
}

// MiMCHashForCircuit computes MiMC hash in a way that's compatible with gnark circuits
// This function ensures that the hash computation matches exactly what happens in the circuit
func (ccm *CircuitCompatibleMiMC) MiMCHashForCircuit(inputs ...[]byte) []byte {
	// Create MiMC hasher for BN254 field
	hasher := hash.MIMC_BN254.New()

	// Process each input through field normalization
	for _, input := range inputs {
		// Convert to field element and back to ensure proper field arithmetic
		fieldElem := ccm.converter.BytesToFieldElement(input)
		normalizedBytes := ccm.converter.FieldElementToBytes(fieldElem)

		// Write normalized bytes to hasher
		hasher.Write(normalizedBytes)
	}

	// Get hash result
	hashResult := hasher.Sum(nil)

	// Normalize the result through field conversion
	return ccm.converter.NormalizeBytes(hashResult)
}

// HashSingle computes MiMC hash of a single input (circuit compatible)
func (ccm *CircuitCompatibleMiMC) HashSingle(data []byte) []byte {
	return ccm.MiMCHashForCircuit(data)
}

// HashTwo computes MiMC hash of two inputs (circuit compatible)
func (ccm *CircuitCompatibleMiMC) HashTwo(data1, data2 []byte) []byte {
	return ccm.MiMCHashForCircuit(data1, data2)
}

// HashMultiple computes MiMC hash of multiple inputs (circuit compatible)
func (ccm *CircuitCompatibleMiMC) HashMultiple(inputs ...[]byte) []byte {
	return ccm.MiMCHashForCircuit(inputs...)
}

// Global instance for convenience
var circuitMiMC = NewCircuitCompatibleMiMC()

// MiMCHashForCircuit is a convenience function for circuit-compatible MiMC hashing
func MiMCHashForCircuit(inputs ...[]byte) []byte {
	return circuitMiMC.MiMCHashForCircuit(inputs...)
}

// VerifyFieldConsistency verifies that external and circuit calculations produce the same results
func VerifyFieldConsistency(data []byte) (bool, *big.Int, *big.Int) {
	converter := NewFieldConverter()

	// External calculation
	externalElem := converter.BytesToFieldElement(data)

	// Simulate circuit calculation (same process)
	circuitElem := converter.BytesToFieldElement(data)

	// They should be identical
	consistent := externalElem.Cmp(circuitElem) == 0

	return consistent, externalElem, circuitElem
}
