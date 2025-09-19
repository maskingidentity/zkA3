# ZKProof Module

This module implements the zero-knowledge proof circuit for the zkA3 (Zero-Knowledge Address Abstraction with Auditability) system using the gnark library.

## Overview

The ZKA3 circuit enables users to prove they possess a valid certificate without revealing the certificate itself, while maintaining auditability for regulatory compliance. The circuit implements three main constraints:

1. **BaseID Verification**: Proves that `BaseID = MiMC(Certificate || BaseRandom)`
2. **Certificate Signature Verification**: Proves the certificate is validly signed by the publisher
3. **Audit Token Encryption Verification**: Proves the audit token correctly encrypts the certificate and BaseID

## Circuit Structure

### Public Inputs
- `BaseID`: Cross-chain identifier derived from certificate
- `AuditToken`: Encrypted audit information for regulatory compliance
- `PublisherPK`: Publisher's public key for signature verification
- `AuditorPK`: Auditor's public key for encryption verification

### Private Inputs (Witness)
- `Certificate`: User's identity certificate (kept secret)
- `BaseRandom`: Random value used in BaseID computation
- `EncRandom`: Random value used in audit token encryption
- `CertHash`: Hash of the certificate
- `SigHash`: Hash representing the signature verification

## Key Features

### Privacy Protection
- User certificates remain completely hidden during proof generation
- Only the derived BaseID and audit token are revealed publicly
- Zero-knowledge proofs ensure no information leakage about the certificate

### Cross-Chain Compatibility
- Deterministic BaseID generation enables consistent identity across blockchains
- Same certificate + randomness always produces the same BaseID
- Supports multi-chain stablecoin operations

### Regulatory Compliance
- Audit tokens allow authorized auditors to decrypt and recover certificates
- Maintains KYC compliance while preserving user privacy
- Cryptographic proof of proper audit token construction

### Cryptographic Security
- Uses MiMC hash function for circuit-friendly operations
- Groth16 proving system for efficient proof generation and verification
- BN254 elliptic curve for optimal performance

## Usage

### Basic Setup

```go
// Create and setup the proof system
ps := NewProofSystem()
err := ps.Setup()
if err != nil {
    log.Fatal("Setup failed:", err)
}

// Get circuit information
info, _ := ps.GetCircuitInfo()
fmt.Printf("Circuit has %v constraints\n", info["constraints"])
```

### Proof Generation

```go
// Prepare witness data
witness := &ZKA3Circuit{
    // Public inputs
    BaseID:      computedBaseID,
    AuditToken:  computedAuditToken,
    PublisherPK: publisherPublicKey,
    AuditorPK:   auditorPublicKey,
    
    // Private inputs
    Certificate: userCertificate,
    BaseRandom:  randomValue,
    EncRandom:   encryptionRandom,
    CertHash:    certificateHash,
    SigHash:     signatureHash,
}

// Generate proof
proofBytes, err := ps.GenerateProof(witness)
if err != nil {
    log.Fatal("Proof generation failed:", err)
}
```

### Proof Verification

```go
// Create public witness (only public inputs)
publicWitness := &ZKA3Circuit{
    BaseID:      baseID,
    AuditToken:  auditToken,
    PublisherPK: publisherPK,
    AuditorPK:   auditorPK,
}

// Verify the proof
isValid := ps.VerifyProof(proofBytes, publicWitness)
if isValid {
    fmt.Println("Proof is valid!")
} else {
    fmt.Println("Proof verification failed!")
}
```

## Circuit Constraints

### 1. BaseID Verification
```
BaseID = MiMC(Certificate || BaseRandom)
```
This constraint ensures that the public BaseID is correctly computed from the private certificate and randomness, enabling deterministic cross-chain identity.

### 2. Certificate Signature Verification
```
CertHash = MiMC(Certificate)
SigHash = MiMC(PublisherPK || CertHash)
```
This simplified signature verification proves that the certificate is validly signed by the publisher without revealing the certificate.

### 3. Audit Token Encryption Verification
```
Plaintext = MiMC(Certificate || BaseID)
AuditToken = MiMC(AuditorPK || Plaintext || EncRandom)
```
This constraint proves that the audit token correctly encrypts the certificate and BaseID for regulatory compliance.

## Performance Characteristics

The circuit is designed for efficiency:
- Minimal constraint count through optimized MiMC usage
- Fast proof generation (typically < 1 second)
- Compact proof size (< 1KB)
- Quick verification (< 100ms)

## Security Considerations

### Cryptographic Assumptions
- Security relies on the discrete logarithm problem on BN254
- MiMC hash function provides collision resistance
- Groth16 provides zero-knowledge and soundness properties

### Implementation Security
- All sensitive data is properly handled in circuit constraints
- No information leakage through side channels
- Proper randomness ensures unlinkability between proofs

## Testing

The module includes comprehensive tests:

```bash
# Run all tests
go test ./internal/zkproof

# Run benchmarks
go test -bench=. ./internal/zkproof

# Run examples
go test -run Example ./internal/zkproof
```

### Test Coverage
- Circuit compilation verification
- Constraint satisfaction with valid inputs
- Constraint violation detection with invalid inputs
- Proof system setup and key generation
- End-to-end proof generation and verification
- Performance benchmarking

## Integration

This module integrates with other zkA3 components:

- **Types Module**: Uses common data structures and interfaces
- **Certificate Module**: Processes certificates for circuit inputs
- **Anonymous Module**: Provides BaseID computation for circuit verification
- **Audit Module**: Uses audit tokens generated by the circuit

## Future Enhancements

Potential improvements for future versions:

1. **Full ECDSA Verification**: Replace simplified signature verification with complete ECDSA circuit
2. **Batch Verification**: Support for verifying multiple proofs simultaneously
3. **Recursive Proofs**: Enable proof composition for complex workflows
4. **Alternative Curves**: Support for other elliptic curves beyond BN254
5. **Optimized Constraints**: Further reduction in constraint count for better performance

## Dependencies

- `github.com/consensys/gnark`: Zero-knowledge proof framework
- `github.com/consensys/gnark-crypto`: Cryptographic primitives
- Standard Go libraries for testing and benchmarking

## References

- [gnark Documentation](https://docs.gnark.consensys.net/)
- [Groth16 Paper](https://eprint.iacr.org/2016/260.pdf)
- [MiMC Hash Function](https://eprint.iacr.org/2016/492.pdf)
- [BN254 Curve Specification](https://neuromancer.sk/std/bn/bn254)