# Setup Module

The setup module handles the initialization of the zkA3 system, including generation of cryptographic parameters and key pairs.

## Overview

This module implements the system initialization requirements (1.1-1.4) from the zkA3 specification:

- **Requirement 1.1**: System initialization with security parameter-based CRS and public parameters
- **Requirement 1.2**: Auditor key generation (encryption/decryption keys)
- **Requirement 1.3**: Publisher key generation (signing/verification keys)  
- **Requirement 1.4**: Key validity verification

## Features

- **Secure System Setup**: Generates cryptographically secure Common Reference String (CRS) and public parameters
- **Multi-Curve Support**: Supports BN254 and secp256k1 elliptic curves
- **Key Generation**: Creates cryptographically secure key pairs for auditors and publishers
- **Key Validation**: Comprehensive validation of generated keys including consistency tests
- **Error Handling**: Detailed error reporting with specific error codes
- **Thread Safety**: Safe for concurrent use

## Usage

### Basic Setup

```go
package main

import (
    "fmt"
    "log"
    "zka3-implementation/internal/setup"
)

func main() {
    // Create setup module
    setupModule := setup.NewSetupModule()
    
    // Initialize system with 128-bit security
    params, err := setupModule.Setup(128)
    if err != nil {
        log.Fatalf("Setup failed: %v", err)
    }
    
    fmt.Printf("System initialized with %d-bit security\n", 
        params.PublicParams.SecurityLevel)
}
```

### Complete Workflow

```go
// 1. System initialization
setupModule := setup.NewSetupModule()
params, err := setupModule.Setup(128)
if err != nil {
    return err
}

// 2. Generate auditor keys (for encryption/decryption)
auditorKeys, err := setupModule.GenerateAuditorKeys(params)
if err != nil {
    return err
}

// 3. Generate publisher keys (for signing/verification)
publisherKeys, err := setupModule.GeneratePublisherKeys(params)
if err != nil {
    return err
}

// 4. Validate generated keys
if err := setupModule.ValidateKeys(auditorKeys); err != nil {
    return err
}
if err := setupModule.ValidateKeys(publisherKeys); err != nil {
    return err
}
```

## API Reference

### SetupModule

The main struct that implements the `SetupInterface`.

#### Methods

##### `NewSetupModule() *SetupModule`

Creates a new setup module instance.

##### `Setup(securityParam int) (*types.SystemParams, error)`

Initializes the zkA3 system with the given security parameter.

**Parameters:**
- `securityParam`: Security level in bits (80-256)

**Returns:**
- `*types.SystemParams`: System parameters including CRS and public parameters
- `error`: Error if setup fails

**Errors:**
- `ErrInvalidSecParam`: Invalid security parameter (< 80 or > 256)
- `ErrSystemSetup`: System setup failure

##### `GenerateAuditorKeys(params *types.SystemParams) (*types.KeyPair, error)`

Generates encryption/decryption key pair for auditor.

**Parameters:**
- `params`: Valid system parameters from Setup()

**Returns:**
- `*types.KeyPair`: Generated key pair
- `error`: Error if key generation fails

**Errors:**
- `ErrInvalidParams`: Invalid system parameters
- `ErrKeyGeneration`: Key generation failure

##### `GeneratePublisherKeys(params *types.SystemParams) (*types.KeyPair, error)`

Generates signing/verification key pair for publisher.

**Parameters:**
- `params`: Valid system parameters from Setup()

**Returns:**
- `*types.KeyPair`: Generated key pair
- `error`: Error if key generation fails

**Errors:**
- `ErrInvalidParams`: Invalid system parameters
- `ErrKeyGeneration`: Key generation failure

##### `ValidateKeys(keyPair *types.KeyPair) error`

Validates the correctness of a key pair.

**Parameters:**
- `keyPair`: Key pair to validate

**Returns:**
- `error`: Error if validation fails, nil if valid

**Errors:**
- `ErrInvalidKey`: Invalid key pair

## Security Considerations

### Cryptographic Security

- **Random Number Generation**: Uses cryptographically secure random number generator
- **Key Sizes**: Fixed key sizes (32 bytes private, 64 bytes public) for consistency
- **Curve Selection**: Supports BN254 (gnark-compatible) and secp256k1 curves
- **Key Validation**: Comprehensive validation including zero-key checks and consistency tests

### Implementation Security

- **Input Validation**: All inputs are validated before processing
- **Error Handling**: Detailed error reporting without leaking sensitive information
- **Memory Safety**: Proper handling of cryptographic material in memory

## Performance

Benchmark results on AMD Ryzen 7 3800XT:

- **Setup (128-bit)**: ~341 ns/op
- **Key Generation**: ~52,700 ns/op
- **Key Validation**: ~110 ns/op

## Testing

The module includes comprehensive tests:

- **Unit Tests**: Test all functions with various inputs
- **Error Cases**: Test all error conditions
- **Concurrency Tests**: Test thread safety
- **Benchmark Tests**: Performance measurements
- **Example Tests**: Usage demonstrations

Run tests:

```bash
# Run all tests
go test ./internal/setup

# Run with verbose output
go test -v ./internal/setup

# Run benchmarks
go test -bench=. ./internal/setup

# Run examples
go test -run Example ./internal/setup
```

## Dependencies

- **gnark-crypto**: BN254 curve operations
- **crypto/ecdsa**: ECDSA key generation
- **crypto/rand**: Secure random number generation
- **crypto/sha256**: Hash functions

## Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| 1000 | `ErrInvalidParams` | Invalid parameters provided |
| 1001 | `ErrKeyGeneration` | Key generation failed |
| 1002 | `ErrSystemSetup` | System setup failed |
| 1003 | `ErrInvalidSecParam` | Invalid security parameter |
| 1603 | `ErrInvalidKey` | Invalid cryptographic key |

## Future Enhancements

- Support for additional elliptic curves (BLS12-381)
- Hardware security module (HSM) integration
- Key derivation functions (KDF) support
- Batch key generation optimization
- Advanced key validation tests