# zkA3 Types Package

This package contains all the core data structures, interfaces, error types, and validation functions for the zkA3 (Zero-Knowledge Address Abstraction with Auditability) system.

## Overview

The types package serves as the foundation for the entire zkA3 system, providing:

- **Core Data Structures**: Essential types for system parameters, certificates, tokens, and proofs
- **Interface Definitions**: Contracts for all major system components
- **Error Handling**: Comprehensive error types and codes
- **Validation**: Input validation functions for all data types
- **Constants**: System-wide constants and configuration defaults

## Core Data Structures

### SystemParams
Represents the system-wide cryptographic parameters including the Common Reference String (CRS) and public parameters.

### Certificate
Digital certificate structure that binds a user ID to a cryptographic signature, enabling KYC compliance.

### AnonymousToken
Contains the cross-chain identifier (BaseID) and encrypted audit token, enabling privacy-preserving transactions.

### ZKProof
Zero-knowledge proof structure containing the proof bytes and public inputs for verification.

### KeyPair
Cryptographic key pair structure for both auditor and publisher keys.

## Interface Definitions

### SetupInterface
Handles system initialization, key generation, and parameter setup.

### CertificateInterface
Manages certificate issuance, verification, and storage operations.

### AnonymousInterface
Handles anonymous token generation and zero-knowledge proof operations.

### AuditInterface
Provides audit functionality for regulatory compliance.

### StorageInterface
Generic storage interface for persistent data management.

### CryptoInterface
Low-level cryptographic operations interface.

### ZKProofInterface
Specialized interface for zero-knowledge proof circuit operations.

## Error Handling

The package provides a comprehensive error system with:

- **Structured Errors**: `ZKA3Error` type with error codes and detailed messages
- **Error Categories**: Organized by system component (1000-1699 range)
- **Predefined Messages**: Standard error messages for common failures
- **Error Utilities**: Helper functions for creating and handling errors

### Error Code Ranges

- 1000-1099: System initialization errors
- 1100-1199: Certificate errors
- 1200-1299: Anonymous token errors
- 1300-1399: Zero-knowledge proof errors
- 1400-1499: Audit errors
- 1500-1599: Storage errors
- 1600-1699: Cryptographic errors

## Validation Functions

All major data types have corresponding validation functions:

- `ValidateSystemParams()`: Validates system parameters
- `ValidateKeyPair()`: Validates cryptographic key pairs
- `ValidateCertificate()`: Validates certificate structure and content
- `ValidateAnonymousToken()`: Validates anonymous token format
- `ValidateZKProof()`: Validates zero-knowledge proof structure
- `ValidateAuditLog()`: Validates audit log entries

## Constants and Configuration

### System Constants
- Default security levels and curve types
- Key sizes and hash sizes
- Storage prefixes for different data types
- Maximum sizes for security constraints

### Configuration Types
- `CurveType`: Supported elliptic curves (BN254, BLS12-381, secp256k1)
- `ProofSystemType`: Supported proof systems (Groth16, PLONK)
- `AuditActivityType`: Types of audit activities
- `Configuration`: System configuration parameters

## Usage Examples

### Creating System Parameters
```go
params := &types.SystemParams{
    CRS: make([]byte, 64),
    PublicParams: &types.PublicParams{
        SecurityLevel: 128,
        CurveType:     "BN254",
    },
}

if err := types.ValidateSystemParams(params); err != nil {
    // Handle validation error
}
```

### Creating a Certificate
```go
cert := &types.Certificate{
    UserID:    "user123",
    Signature: signature,
    Timestamp: time.Now(),
    Nonce:     nonce,
}

if err := types.ValidateCertificate(cert); err != nil {
    // Handle validation error
}
```

### Error Handling
```go
if err := someOperation(); err != nil {
    if zka3Err, ok := err.(*types.ZKA3Error); ok {
        switch zka3Err.Code {
        case types.ErrInvalidParams:
            // Handle invalid parameters
        case types.ErrCertificateInvalid:
            // Handle invalid certificate
        default:
            // Handle other errors
        }
    }
}
```

## Testing

The package includes comprehensive unit tests covering:

- Data structure validation
- Error creation and handling
- Configuration defaults
- Edge cases and boundary conditions

Run tests with:
```bash
go test ./internal/types -v
```

## Dependencies

This package has minimal external dependencies:
- Standard Go library (`time`, `fmt`)
- No external cryptographic libraries (those are handled by implementing modules)

## Thread Safety

The types themselves are not thread-safe, but they are designed to be immutable after creation. Implementing modules should handle concurrency as needed.