# zkA3 API Documentation

This document provides comprehensive API documentation for the zkA3 (Zero-Knowledge Address Abstraction with Auditability) system.

## Table of Contents

- [Overview](#overview)
- [Setup Module API](#setup-module-api)
- [Certificate Module API](#certificate-module-api)
- [Anonymous Token Module API](#anonymous-token-module-api)
- [ZK Proof Module API](#zk-proof-module-api)
- [Audit Module API](#audit-module-api)
- [Types and Data Structures](#types-and-data-structures)
- [Error Handling](#error-handling)
- [Usage Examples](#usage-examples)

## Overview

The zkA3 API is organized into five main modules, each providing specific functionality:

1. **Setup Module**: System initialization and key generation
2. **Certificate Module**: Digital certificate management
3. **Anonymous Token Module**: Privacy-preserving token generation
4. **ZK Proof Module**: Zero-knowledge proof operations
5. **Audit Module**: Regulatory compliance and auditing

All modules use consistent error handling and data structures defined in the `types` package.

## Setup Module API

### Package: `internal/setup`

The setup module handles system initialization and cryptographic key generation.

#### SetupInterface

```go
type SetupInterface interface {
    Setup(securityParam int) (*types.SystemParams, error)
    GenerateAuditorKeys(params *types.SystemParams) (*types.KeyPair, error)
    GeneratePublisherKeys(params *types.SystemParams) (*types.KeyPair, error)
    ValidateKeys(keyPair *types.KeyPair) error
}
```

#### Functions

##### NewSetupModule

```go
func NewSetupModule() *SetupModule
```

Creates a new setup module instance.

**Returns:**
- `*SetupModule`: New setup module instance

**Example:**
```go
setupModule := setup.NewSetupModule()
```

##### Setup

```go
func (s *SetupModule) Setup(securityParam int) (*types.SystemParams, error)
```

Initializes the zkA3 system with the specified security parameter.

**Parameters:**
- `securityParam int`: Security level in bits (80-256)

**Returns:**
- `*types.SystemParams`: System parameters including CRS and public parameters
- `error`: Error if setup fails

**Errors:**
- `ErrInvalidSecParam`: Security parameter out of valid range
- `ErrSystemSetup`: System setup failure

**Example:**
```go
params, err := setupModule.Setup(128)
if err != nil {
    log.Fatalf("Setup failed: %v", err)
}
```

##### GenerateAuditorKeys

```go
func (s *SetupModule) GenerateAuditorKeys(params *types.SystemParams) (*types.KeyPair, error)
```

Generates encryption/decryption key pair for auditor operations.

**Parameters:**
- `params *types.SystemParams`: Valid system parameters from Setup()

**Returns:**
- `*types.KeyPair`: Generated auditor key pair
- `error`: Error if key generation fails

**Errors:**
- `ErrInvalidParams`: Invalid system parameters
- `ErrKeyGeneration`: Key generation failure

**Example:**
```go
auditorKeys, err := setupModule.GenerateAuditorKeys(params)
if err != nil {
    log.Fatalf("Auditor key generation failed: %v", err)
}
```

##### GeneratePublisherKeys

```go
func (s *SetupModule) GeneratePublisherKeys(params *types.SystemParams) (*types.KeyPair, error)
```

Generates signing/verification key pair for certificate operations.

**Parameters:**
- `params *types.SystemParams`: Valid system parameters from Setup()

**Returns:**
- `*types.KeyPair`: Generated publisher key pair
- `error`: Error if key generation fails

**Errors:**
- `ErrInvalidParams`: Invalid system parameters
- `ErrKeyGeneration`: Key generation failure

**Example:**
```go
publisherKeys, err := setupModule.GeneratePublisherKeys(params)
if err != nil {
    log.Fatalf("Publisher key generation failed: %v", err)
}
```

##### ValidateKeys

```go
func (s *SetupModule) ValidateKeys(keyPair *types.KeyPair) error
```

Validates the correctness and security of a key pair.

**Parameters:**
- `keyPair *types.KeyPair`: Key pair to validate

**Returns:**
- `error`: Error if validation fails, nil if valid

**Errors:**
- `ErrInvalidKey`: Invalid key pair

**Example:**
```go
if err := setupModule.ValidateKeys(auditorKeys); err != nil {
    log.Fatalf("Key validation failed: %v", err)
}
```

## Certificate Module API

### Package: `internal/certificate`

The certificate module manages digital certificate issuance, verification, and storage.

#### CertificateInterface

```go
type CertificateInterface interface {
    IssueCertificate(publisherSK []byte, userID string) (*types.Certificate, error)
    VerifyCertificate(publisherPK []byte, userID string, cert *types.Certificate) bool
    StoreCertificate(userID string, cert *types.Certificate) error
    GetCertificate(userID string) (*types.Certificate, error)
    ListCertificates() ([]*types.Certificate, error)
}
```

#### Functions

##### NewCertificateManager

```go
func NewCertificateManager() *CertificateManager
```

Creates a new certificate manager instance.

**Returns:**
- `*CertificateManager`: New certificate manager instance

**Example:**
```go
manager := certificate.NewCertificateManager()
```

##### IssueCertificate

```go
func (cm *CertificateManager) IssueCertificate(publisherSK []byte, userID string) (*types.Certificate, error)
```

Issues a digital certificate for the specified user ID using ECDSA signature.

**Parameters:**
- `publisherSK []byte`: Publisher's private key (32 bytes)
- `userID string`: User identifier

**Returns:**
- `*types.Certificate`: Issued certificate
- `error`: Error if certificate issuance fails

**Errors:**
- `ErrInvalidParams`: Invalid parameters
- `ErrInvalidKey`: Invalid private key
- `ErrCertificateGeneration`: Certificate creation failure

**Example:**
```go
cert, err := manager.IssueCertificate(publisherPrivateKey, "user123")
if err != nil {
    log.Fatalf("Certificate issuance failed: %v", err)
}
```

##### VerifyCertificate

```go
func (cm *CertificateManager) VerifyCertificate(publisherPK []byte, userID string, cert *types.Certificate) bool
```

Verifies the validity of a certificate using the publisher's public key.

**Parameters:**
- `publisherPK []byte`: Publisher's public key (65 bytes, uncompressed)
- `userID string`: User identifier
- `cert *types.Certificate`: Certificate to verify

**Returns:**
- `bool`: True if certificate is valid, false otherwise

**Example:**
```go
isValid := manager.VerifyCertificate(publisherPublicKey, "user123", cert)
if !isValid {
    log.Println("Certificate verification failed")
}
```

##### StoreCertificate

```go
func (cm *CertificateManager) StoreCertificate(userID string, cert *types.Certificate) error
```

Stores a certificate in the local certificate store.

**Parameters:**
- `userID string`: User identifier
- `cert *types.Certificate`: Certificate to store

**Returns:**
- `error`: Error if storage fails

**Errors:**
- `ErrInvalidParams`: Invalid parameters
- `ErrStorageError`: Storage operation failure

**Example:**
```go
err := manager.StoreCertificate("user123", cert)
if err != nil {
    log.Fatalf("Certificate storage failed: %v", err)
}
```

##### GetCertificate

```go
func (cm *CertificateManager) GetCertificate(userID string) (*types.Certificate, error)
```

Retrieves a certificate from the local certificate store.

**Parameters:**
- `userID string`: User identifier

**Returns:**
- `*types.Certificate`: Retrieved certificate
- `error`: Error if retrieval fails

**Errors:**
- `ErrCertificateNotFound`: Certificate not found
- `ErrStorageError`: Storage operation failure

**Example:**
```go
cert, err := manager.GetCertificate("user123")
if err != nil {
    log.Fatalf("Certificate retrieval failed: %v", err)
}
```

##### ListCertificates

```go
func (cm *CertificateManager) ListCertificates() ([]*types.Certificate, error)
```

Lists all certificates in the local certificate store.

**Returns:**
- `[]*types.Certificate`: List of all certificates
- `error`: Error if listing fails

**Errors:**
- `ErrStorageError`: Storage operation failure

**Example:**
```go
allCerts, err := manager.ListCertificates()
if err != nil {
    log.Fatalf("Certificate listing failed: %v", err)
}
fmt.Printf("Total certificates: %d\n", len(allCerts))
```

## Anonymous Token Module API

### Package: `internal/anonymous`

The anonymous token module generates privacy-preserving tokens with cross-chain compatibility.

#### AnonymousInterface

```go
type AnonymousInterface interface {
    GenerateAnonymousToken(cert *types.Certificate, baseRandom []byte, auditorPK []byte) (*types.AnonymousToken, error)
    ComputeBaseID(cert *types.Certificate, baseRandom []byte) ([]byte, error)
    DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error)
}
```

#### Functions

##### NewTokenGenerator

```go
func NewTokenGenerator() *TokenGenerator
```

Creates a new token generator instance.

**Returns:**
- `*TokenGenerator`: New token generator instance

**Example:**
```go
tg := anonymous.NewTokenGenerator()
```

##### GenerateAnonymousToken

```go
func (tg *TokenGenerator) GenerateAnonymousToken(cert *types.Certificate, baseRandom []byte, auditorPK []byte) (*types.AnonymousToken, error)
```

Generates a complete anonymous token containing BaseID and encrypted audit token.

**Parameters:**
- `cert *types.Certificate`: User certificate
- `baseRandom []byte`: Random value for BaseID generation (32 bytes)
- `auditorPK []byte`: Auditor's public key for encryption

**Returns:**
- `*types.AnonymousToken`: Generated anonymous token
- `error`: Error if token generation fails

**Errors:**
- `ErrInvalidParams`: Invalid parameters
- `ErrTokenGeneration`: Token generation failure

**Example:**
```go
token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPublicKey)
if err != nil {
    log.Fatalf("Token generation failed: %v", err)
}
```

##### ComputeBaseID

```go
func (tg *TokenGenerator) ComputeBaseID(cert *types.Certificate, baseRandom []byte) ([]byte, error)
```

Computes a deterministic cross-chain identifier using H(cert||r_base).

**Parameters:**
- `cert *types.Certificate`: User certificate
- `baseRandom []byte`: Random value for BaseID generation (32 bytes)

**Returns:**
- `[]byte`: Computed BaseID (32 bytes)
- `error`: Error if computation fails

**Errors:**
- `ErrInvalidParams`: Invalid parameters
- `ErrHashComputation`: Hash computation failure

**Example:**
```go
baseID, err := tg.ComputeBaseID(cert, baseRandom)
if err != nil {
    log.Fatalf("BaseID computation failed: %v", err)
}
fmt.Printf("Cross-chain ID: %x\n", baseID)
```

##### DecryptAuditToken

```go
func (tg *TokenGenerator) DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error)
```

Decrypts an audit token to recover the original certificate and BaseID.

**Parameters:**
- `auditorSK []byte`: Auditor's private key
- `auditToken []byte`: Encrypted audit token

**Returns:**
- `*types.Certificate`: Recovered certificate
- `[]byte`: Recovered BaseID
- `error`: Error if decryption fails

**Errors:**
- `ErrInvalidParams`: Invalid parameters
- `ErrDecryptionFailed`: Decryption failure

**Example:**
```go
cert, baseID, err := tg.DecryptAuditToken(auditorPrivateKey, token.AuditToken)
if err != nil {
    log.Fatalf("Audit token decryption failed: %v", err)
}
```

## ZK Proof Module API

### Package: `internal/zkproof`

The ZK proof module implements zero-knowledge proof generation and verification using gnark.

#### ZKProofInterface

```go
type ZKProofInterface interface {
    Setup() error
    GenerateProof(witness *ZKA3Circuit) ([]byte, error)
    VerifyProof(proofBytes []byte, publicWitness *ZKA3Circuit) bool
    GetCircuitInfo() (map[string]interface{}, error)
}
```

#### Functions

##### NewProofSystem

```go
func NewProofSystem() *ProofSystem
```

Creates a new proof system instance.

**Returns:**
- `*ProofSystem`: New proof system instance

**Example:**
```go
ps := zkproof.NewProofSystem()
```

##### Setup

```go
func (ps *ProofSystem) Setup() error
```

Initializes the zero-knowledge proof system and compiles the circuit.

**Returns:**
- `error`: Error if setup fails

**Errors:**
- `ErrCircuitCompilation`: Circuit compilation failure
- `ErrSetupGeneration`: Setup generation failure

**Example:**
```go
err := ps.Setup()
if err != nil {
    log.Fatalf("ZK proof system setup failed: %v", err)
}
```

##### GenerateProof

```go
func (ps *ProofSystem) GenerateProof(witness *ZKA3Circuit) ([]byte, error)
```

Generates a zero-knowledge proof for the given witness.

**Parameters:**
- `witness *ZKA3Circuit`: Complete witness including public and private inputs

**Returns:**
- `[]byte`: Generated proof
- `error`: Error if proof generation fails

**Errors:**
- `ErrProofGeneration`: Proof generation failure
- `ErrInvalidWitness`: Invalid witness data

**Example:**
```go
witness := &ZKA3Circuit{
    BaseID:      baseID,
    AuditToken:  auditToken,
    PublisherPK: publisherPK,
    AuditorPK:   auditorPK,
    Certificate: cert,
    BaseRandom:  baseRandom,
    EncRandom:   encRandom,
    CertHash:    certHash,
    SigHash:     sigHash,
}

proofBytes, err := ps.GenerateProof(witness)
if err != nil {
    log.Fatalf("Proof generation failed: %v", err)
}
```

##### VerifyProof

```go
func (ps *ProofSystem) VerifyProof(proofBytes []byte, publicWitness *ZKA3Circuit) bool
```

Verifies a zero-knowledge proof using only public inputs.

**Parameters:**
- `proofBytes []byte`: Proof to verify
- `publicWitness *ZKA3Circuit`: Public inputs only

**Returns:**
- `bool`: True if proof is valid, false otherwise

**Example:**
```go
publicWitness := &ZKA3Circuit{
    BaseID:      baseID,
    AuditToken:  auditToken,
    PublisherPK: publisherPK,
    AuditorPK:   auditorPK,
}

isValid := ps.VerifyProof(proofBytes, publicWitness)
if isValid {
    fmt.Println("Proof is valid!")
}
```

##### GetCircuitInfo

```go
func (ps *ProofSystem) GetCircuitInfo() (map[string]interface{}, error)
```

Returns information about the compiled circuit.

**Returns:**
- `map[string]interface{}`: Circuit information including constraint count
- `error`: Error if information retrieval fails

**Example:**
```go
info, err := ps.GetCircuitInfo()
if err == nil {
    fmt.Printf("Circuit constraints: %v\n", info["constraints"])
}
```

## Audit Module API

### Package: `internal/audit`

The audit module provides regulatory compliance functionality with comprehensive logging.

#### AuditInterface

```go
type AuditInterface interface {
    DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error)
    QueryOriginalID(cert *types.Certificate) (string, error)
    PerformAudit(auditorID string, auditorSK []byte, auditToken []byte) (string, []byte, error)
    LogAuditActivity(log *types.AuditLog) error
    GetAuditLogs(auditorID string, startTime, endTime *time.Time) ([]*types.AuditLog, error)
}
```

#### Functions

##### NewAuditModule

```go
func NewAuditModule(logFile string) *AuditModule
```

Creates a new audit module instance with specified log file.

**Parameters:**
- `logFile string`: Path to audit log file

**Returns:**
- `*AuditModule`: New audit module instance

**Example:**
```go
auditModule := audit.NewAuditModule("audit.log")
```

##### DecryptAuditToken

```go
func (am *AuditModule) DecryptAuditToken(auditorSK []byte, auditToken []byte) (*types.Certificate, []byte, error)
```

Decrypts an audit token to recover certificate and BaseID.

**Parameters:**
- `auditorSK []byte`: Auditor's private key
- `auditToken []byte`: Encrypted audit token

**Returns:**
- `*types.Certificate`: Recovered certificate
- `[]byte`: Recovered BaseID
- `error`: Error if decryption fails

**Errors:**
- `ErrDecryptionFailed`: Decryption failure
- `ErrInvalidAuditToken`: Invalid audit token

**Example:**
```go
cert, baseID, err := auditModule.DecryptAuditToken(auditorSK, auditToken)
if err != nil {
    log.Fatalf("Audit token decryption failed: %v", err)
}
```

##### QueryOriginalID

```go
func (am *AuditModule) QueryOriginalID(cert *types.Certificate) (string, error)
```

Queries the original user ID from a recovered certificate.

**Parameters:**
- `cert *types.Certificate`: Certificate to query

**Returns:**
- `string`: Original user ID
- `error`: Error if query fails

**Errors:**
- `ErrCertificateNotFound`: Certificate not found in store

**Example:**
```go
userID, err := auditModule.QueryOriginalID(cert)
if err != nil {
    log.Fatalf("User ID query failed: %v", err)
}
```

##### PerformAudit

```go
func (am *AuditModule) PerformAudit(auditorID string, auditorSK []byte, auditToken []byte) (string, []byte, error)
```

Performs a complete audit operation including decryption, ID query, and logging.

**Parameters:**
- `auditorID string`: Auditor identifier
- `auditorSK []byte`: Auditor's private key
- `auditToken []byte`: Encrypted audit token

**Returns:**
- `string`: Original user ID
- `[]byte`: BaseID
- `error`: Error if audit fails

**Errors:**
- `ErrUnauthorizedAudit`: Unauthorized auditor
- `ErrDecryptionFailed`: Decryption failure
- `ErrAuditLogFailed`: Logging failure

**Example:**
```go
userID, baseID, err := auditModule.PerformAudit("auditor_001", auditorSK, auditToken)
if err != nil {
    log.Fatalf("Audit operation failed: %v", err)
}
```

##### LogAuditActivity

```go
func (am *AuditModule) LogAuditActivity(log *types.AuditLog) error
```

Records an audit activity in the persistent log.

**Parameters:**
- `log *types.AuditLog`: Audit log entry

**Returns:**
- `error`: Error if logging fails

**Errors:**
- `ErrAuditLogFailed`: Logging failure

**Example:**
```go
logEntry := &types.AuditLog{
    Timestamp: time.Now(),
    Activity:  "Identity Verification",
    UserID:    "user123",
    AuditorID: "auditor_001",
    Success:   true,
}

err := auditModule.LogAuditActivity(logEntry)
if err != nil {
    log.Fatalf("Audit logging failed: %v", err)
}
```

##### GetAuditLogs

```go
func (am *AuditModule) GetAuditLogs(auditorID string, startTime, endTime *time.Time) ([]*types.AuditLog, error)
```

Retrieves audit logs with optional filtering.

**Parameters:**
- `auditorID string`: Filter by auditor ID (empty for all)
- `startTime *time.Time`: Filter start time (nil for no limit)
- `endTime *time.Time`: Filter end time (nil for no limit)

**Returns:**
- `[]*types.AuditLog`: Filtered audit logs
- `error`: Error if retrieval fails

**Example:**
```go
// Get all logs
allLogs, err := auditModule.GetAuditLogs("", nil, nil)

// Get logs for specific auditor
auditorLogs, err := auditModule.GetAuditLogs("auditor_001", nil, nil)

// Get logs for time range
startTime := time.Now().Add(-24 * time.Hour)
endTime := time.Now()
recentLogs, err := auditModule.GetAuditLogs("", &startTime, &endTime)
```

## Types and Data Structures

### Package: `internal/types`

Common data structures used throughout the zkA3 system.

#### SystemParams

```go
type SystemParams struct {
    CRS          []byte        // Common Reference String
    PublicParams *PublicParams // Public parameters
}

type PublicParams struct {
    SecurityLevel int    // Security level in bits
    Curve        string  // Elliptic curve name
    Generator    []byte  // Generator point
}
```

#### KeyPair

```go
type KeyPair struct {
    PublicKey  []byte // Public key bytes
    PrivateKey []byte // Private key bytes
}
```

#### Certificate

```go
type Certificate struct {
    UserID    string    // User identifier
    Signature []byte    // ECDSA signature (64 bytes)
    Timestamp time.Time // Certificate issuance time
    Nonce     []byte    // Random nonce (32 bytes)
}
```

#### AnonymousToken

```go
type AnonymousToken struct {
    BaseID     []byte // Cross-chain identifier (32 bytes)
    AuditToken []byte // Encrypted audit token
}
```

#### ZKProof

```go
type ZKProof struct {
    Proof        []byte // Zero-knowledge proof
    PublicInputs []byte // Public inputs
}
```

#### AuditLog

```go
type AuditLog struct {
    Timestamp time.Time // Log timestamp
    Activity  string    // Activity description
    UserID    string    // User identifier
    AuditorID string    // Auditor identifier
    Success   bool      // Operation success status
    Details   string    // Additional details
}
```

#### ZKA3Circuit

```go
type ZKA3Circuit struct {
    // Public inputs
    BaseID      frontend.Variable `gnark:",public"`
    AuditToken  frontend.Variable `gnark:",public"`
    PublisherPK frontend.Variable `gnark:",public"`
    AuditorPK   frontend.Variable `gnark:",public"`
    
    // Private inputs (witness)
    Certificate frontend.Variable
    BaseRandom  frontend.Variable
    EncRandom   frontend.Variable
    CertHash    frontend.Variable
    SigHash     frontend.Variable
}
```

## Error Handling

### Error Codes

The zkA3 system uses structured error codes for consistent error handling:

| Code | Constant | Description |
|------|----------|-------------|
| 1000 | `ErrInvalidParams` | Invalid parameters provided |
| 1001 | `ErrKeyGeneration` | Key generation failed |
| 1002 | `ErrSystemSetup` | System setup failed |
| 1003 | `ErrInvalidSecParam` | Invalid security parameter |
| 1100 | `ErrCertificateGeneration` | Certificate creation failed |
| 1101 | `ErrCertificateNotFound` | Certificate not found |
| 1102 | `ErrStorageError` | Storage operation failed |
| 1200 | `ErrTokenGeneration` | Token generation failed |
| 1201 | `ErrHashComputation` | Hash computation failed |
| 1300 | `ErrCircuitCompilation` | Circuit compilation failed |
| 1301 | `ErrProofGeneration` | Proof generation failed |
| 1302 | `ErrProofVerification` | Proof verification failed |
| 1303 | `ErrInvalidWitness` | Invalid witness data |
| 1400 | `ErrDecryptionFailed` | Decryption failed |
| 1401 | `ErrAuditLogFailed` | Audit logging failed |
| 1402 | `ErrUnauthorizedAudit` | Unauthorized audit attempt |
| 1403 | `ErrInvalidAuditToken` | Invalid audit token |
| 1600 | `ErrInvalidKey` | Invalid cryptographic key |
| 1601 | `ErrRandomGeneration` | Random number generation failed |

### Error Structure

```go
type ZKA3Error struct {
    Code    int    // Error code
    Message string // Error message
    Details string // Additional details
}

func (e *ZKA3Error) Error() string {
    return fmt.Sprintf("ZKA3 Error %d: %s", e.Code, e.Message)
}
```

### Error Handling Best Practices

1. **Check All Errors**: Always check and handle returned errors
2. **Use Error Codes**: Use error codes for programmatic error handling
3. **Log Appropriately**: Log errors with appropriate detail level
4. **Fail Safely**: Ensure system fails to a safe state on errors

```go
// Good error handling example
cert, err := manager.IssueCertificate(publisherSK, userID)
if err != nil {
    var zka3Err *types.ZKA3Error
    if errors.As(err, &zka3Err) {
        switch zka3Err.Code {
        case types.ErrInvalidKey:
            log.Printf("Invalid key provided: %v", err)
            return handleInvalidKey()
        case types.ErrCertificateGeneration:
            log.Printf("Certificate generation failed: %v", err)
            return handleGenerationFailure()
        default:
            log.Printf("Unexpected error: %v", err)
            return handleUnexpectedError()
        }
    }
    return err
}
```

## Usage Examples

### Complete Workflow Example

```go
package main

import (
    "crypto/rand"
    "log"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/zkproof"
    "zka3-implementation/internal/audit"
)

func main() {
    // 1. System Setup
    setupModule := setup.NewSetupModule()
    params, err := setupModule.Setup(128)
    if err != nil {
        log.Fatalf("Setup failed: %v", err)
    }
    
    // 2. Generate Keys
    auditorKeys, err := setupModule.GenerateAuditorKeys(params)
    if err != nil {
        log.Fatalf("Auditor key generation failed: %v", err)
    }
    
    publisherKeys, err := setupModule.GeneratePublisherKeys(params)
    if err != nil {
        log.Fatalf("Publisher key generation failed: %v", err)
    }
    
    // 3. Certificate Management
    certManager := certificate.NewCertificateManager()
    cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, "user123")
    if err != nil {
        log.Fatalf("Certificate issuance failed: %v", err)
    }
    
    // 4. Anonymous Token Generation
    tokenGenerator := anonymous.NewTokenGenerator()
    baseRandom := make([]byte, 32)
    rand.Read(baseRandom)
    
    token, err := tokenGenerator.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
    if err != nil {
        log.Fatalf("Token generation failed: %v", err)
    }
    
    // 5. Zero-Knowledge Proof (demonstration)
    proofSystem := zkproof.NewProofSystem()
    err = proofSystem.Setup()
    if err != nil {
        log.Printf("ZK proof setup failed (expected): %v", err)
    }
    
    // 6. Audit Operations
    auditModule := audit.NewAuditModule("audit.log")
    auditModule.SetCertificateManager(certManager)
    
    userID, baseID, err := auditModule.PerformAudit("auditor_001", auditorKeys.PrivateKey, token.AuditToken)
    if err != nil {
        log.Fatalf("Audit failed: %v", err)
    }
    
    log.Printf("Audit successful - User ID: %s, BaseID: %x", userID, baseID)
}
```

### Cross-Chain Identity Example

```go
func demonstrateCrossChainIdentity() {
    // Setup
    tg := anonymous.NewTokenGenerator()
    
    // Same certificate and randomness
    cert := &types.Certificate{UserID: "alice@example.com"}
    baseRandom := make([]byte, 32)
    // Use fixed randomness for demonstration
    copy(baseRandom, []byte("fixed_random_value_for_demo_use"))
    
    // Generate BaseID for different chains
    chains := []string{"Ethereum", "Polygon", "Arbitrum", "Optimism", "Base"}
    
    var baseIDs [][]byte
    for _, chain := range chains {
        baseID, err := tg.ComputeBaseID(cert, baseRandom)
        if err != nil {
            log.Fatalf("BaseID computation failed for %s: %v", chain, err)
        }
        baseIDs = append(baseIDs, baseID)
        log.Printf("%s BaseID: %x", chain, baseID)
    }
    
    // Verify all BaseIDs are identical
    for i := 1; i < len(baseIDs); i++ {
        if !bytes.Equal(baseIDs[0], baseIDs[i]) {
            log.Fatalf("BaseID mismatch between chains!")
        }
    }
    
    log.Println("Cross-chain identity consistency verified!")
}
```

### Audit Logging Example

```go
func demonstrateAuditLogging() {
    auditModule := audit.NewAuditModule("demo_audit.log")
    
    // Add authorized auditor
    err := auditModule.AddAuthorizedAuditor("auditor_001")
    if err != nil {
        log.Fatalf("Failed to authorize auditor: %v", err)
    }
    
    // Log various audit activities
    activities := []string{
        "Identity Verification",
        "Compliance Check",
        "Regulatory Inquiry",
        "Suspicious Activity Investigation",
    }
    
    for i, activity := range activities {
        logEntry := &types.AuditLog{
            Timestamp: time.Now(),
            Activity:  activity,
            UserID:    fmt.Sprintf("user%03d", i+1),
            AuditorID: "auditor_001",
            Success:   true,
            Details:   fmt.Sprintf("Routine %s completed successfully", activity),
        }
        
        err := auditModule.LogAuditActivity(logEntry)
        if err != nil {
            log.Printf("Failed to log activity: %v", err)
        }
    }
    
    // Retrieve and display logs
    logs, err := auditModule.GetAuditLogs("", nil, nil)
    if err != nil {
        log.Fatalf("Failed to retrieve logs: %v", err)
    }
    
    log.Printf("Total audit logs: %d", len(logs))
    for _, logEntry := range logs {
        log.Printf("[%s] %s - User: %s, Auditor: %s, Success: %t",
            logEntry.Timestamp.Format("2006-01-02 15:04:05"),
            logEntry.Activity,
            logEntry.UserID,
            logEntry.AuditorID,
            logEntry.Success)
    }
}
```

This API documentation provides comprehensive coverage of all zkA3 modules and their functionality. For more detailed examples and usage patterns, refer to the examples in the `examples/` directory and the test files in each module.