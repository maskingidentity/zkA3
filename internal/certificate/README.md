# Certificate Management Module

This module implements the certificate management functionality for the zkA3 system, providing secure certificate issuance, verification, and storage capabilities using ECDSA signatures.

## Features

- **Certificate Issuance**: Creates digital certificates for user identities using ECDSA signatures
- **Certificate Verification**: Verifies certificate validity using publisher's public key
- **Certificate Storage**: Thread-safe in-memory storage for certificates
- **Certificate Retrieval**: Query certificates by user ID
- **ECDSA Support**: Uses P-256 elliptic curve for cryptographic operations

## Components

### CertificateManager

The main interface for certificate operations:

```go
manager := certificate.NewCertificateManager()

// Issue a certificate
cert, err := manager.IssueCertificate(publisherPrivateKey, "user123")
if err != nil {
    log.Fatal(err)
}

// Verify a certificate
isValid := manager.VerifyCertificate(publisherPublicKey, "user123", cert)
if !isValid {
    log.Println("Certificate verification failed")
}

// Store and retrieve certificates
err = manager.StoreCertificate("user123", cert)
cert, err = manager.GetCertificate("user123")
allCerts, err := manager.ListCertificates()
```

### CertificateStore

Thread-safe storage for certificates:

```go
store := certificate.NewCertificateStore()

// Store a certificate
err := store.StoreCertificate("user123", cert)

// Retrieve a certificate
cert, err := store.GetCertificate("user123")

// List all certificates
allCerts, err := store.ListCertificates()
```

## Certificate Structure

Certificates contain the following fields:

```go
type Certificate struct {
    UserID    string    // User identifier
    Signature []byte    // ECDSA signature (64 bytes)
    Timestamp time.Time // Certificate issuance time
    Nonce     []byte    // Random nonce for uniqueness (32 bytes)
}
```

## Key Format

### Private Key
- **Length**: 32 bytes
- **Format**: Raw bytes representing the private key scalar
- **Curve**: P-256 (secp256r1)

### Public Key
- **Length**: 65 bytes
- **Format**: Uncompressed point format (0x04 + X + Y coordinates)
- **Curve**: P-256 (secp256r1)

## Security Features

1. **ECDSA Signatures**: Uses industry-standard ECDSA with P-256 curve
2. **Nonce Generation**: Each certificate includes a cryptographically secure random nonce
3. **Message Construction**: Deterministic message creation for signing (UserID + Timestamp + Nonce)
4. **Thread Safety**: All storage operations are protected with read-write mutexes
5. **Input Validation**: Comprehensive validation of all inputs and parameters

## Error Handling

The module uses the zkA3 error system with specific error codes:

- `ErrInvalidParams`: Invalid input parameters
- `ErrInvalidKey`: Invalid cryptographic key
- `ErrCertificateGeneration`: Certificate creation failed
- `ErrCertificateNotFound`: Certificate not found in storage
- `ErrStorageError`: Storage operation failed
- `ErrRandomGeneration`: Random number generation failed

## Performance

Benchmark results on AMD Ryzen 7 3800XT:

- **Certificate Issuance**: ~44,230 ns/op (~22,600 ops/sec)
- **Certificate Verification**: ~64,226 ns/op (~15,600 ops/sec)

## Requirements Satisfied

This implementation satisfies the following requirements from the specification:

- **Requirement 2.1**: Certificate issuance with ECDSA signatures
- **Requirement 2.2**: Certificate storage in local table
- **Requirement 2.3**: Certificate verification using publisher's public key
- **Requirement 2.4**: Error handling for invalid certificates

## Usage Example

```go
package main

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "fmt"
    "log"

    "zka3-implementation/internal/certificate"
)

func main() {
    // Generate publisher key pair
    privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    if err != nil {
        log.Fatal(err)
    }

    // Convert to byte format
    privKeyBytes := make([]byte, 32)
    privateKey.D.FillBytes(privKeyBytes)

    pubKeyBytes := make([]byte, 65)
    pubKeyBytes[0] = 0x04
    privateKey.PublicKey.X.FillBytes(pubKeyBytes[1:33])
    privateKey.PublicKey.Y.FillBytes(pubKeyBytes[33:65])

    // Create certificate manager
    manager := certificate.NewCertificateManager()

    // Issue a certificate
    cert, err := manager.IssueCertificate(privKeyBytes, "alice@example.com")
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("Certificate issued for user: %s\n", cert.UserID)

    // Verify the certificate
    isValid := manager.VerifyCertificate(pubKeyBytes, "alice@example.com", cert)
    if isValid {
        fmt.Println("Certificate is valid!")
    } else {
        fmt.Println("Certificate verification failed!")
    }

    // List all certificates
    allCerts, err := manager.ListCertificates()
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("Total certificates stored: %d\n", len(allCerts))
}
```

## Testing

Run the test suite:

```bash
# Run all tests
go test -v ./internal/certificate

# Run benchmarks
go test -bench=. ./internal/certificate

# Run tests with coverage
go test -cover ./internal/certificate
```

## Dependencies

- Go standard library (`crypto/ecdsa`, `crypto/elliptic`, `crypto/rand`, `crypto/sha256`)
- zkA3 types package (`zka3-implementation/internal/types`)