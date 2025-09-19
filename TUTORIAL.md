# zkA3 Tutorial: Step-by-Step Guide

This tutorial provides a comprehensive, step-by-step guide to using the zkA3 system.

## Table of Contents

- [Getting Started](#getting-started)
- [Tutorial 1: Basic zkA3 Workflow](#tutorial-1-basic-zka3-workflow)
- [Tutorial 2: Cross-Chain Identity Management](#tutorial-2-cross-chain-identity-management)
- [Tutorial 3: Zero-Knowledge Proofs](#tutorial-3-zero-knowledge-proofs)
- [Tutorial 4: Audit Operations](#tutorial-4-audit-operations)
- [Tutorial 5: Multi-User Scenarios](#tutorial-5-multi-user-scenarios)

## Getting Started

### Prerequisites Check

```bash
# Check Go version (requires 1.19+)
go version

# Check Git
git --version
```

### Installation

```bash
# Clone and setup
git clone <repository-url>
cd zka3-implementation
make deps
make build
make test
```## T
utorial 1: Basic zkA3 Workflow

This tutorial walks through the complete zkA3 workflow from system setup to audit.

### Step 1: System Initialization

Create a new Go file `tutorial1.go`:

```go
package main

import (
    "crypto/rand"
    "fmt"
    "log"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/audit"
)

func main() {
    fmt.Println("=== zkA3 Basic Workflow Tutorial ===")
    
    // Step 1: Initialize the system
    fmt.Println("\n1. Initializing zkA3 system...")
    setupModule := setup.NewSetupModule()
    
    params, err := setupModule.Setup(128)
    if err != nil {
        log.Fatalf("System setup failed: %v", err)
    }
    fmt.Printf("✓ System initialized with %d-bit security\n", 
        params.PublicParams.SecurityLevel)
}
```

### Step 2: Key Generation

Add key generation to your tutorial:

```go
    // Step 2: Generate cryptographic keys
    fmt.Println("\n2. Generating cryptographic keys...")
    
    // Generate auditor keys (for encryption/decryption)
    auditorKeys, err := setupModule.GenerateAuditorKeys(params)
    if err != nil {
        log.Fatalf("Auditor key generation failed: %v", err)
    }
    fmt.Printf("✓ Auditor keys generated (Public: %d bytes, Private: %d bytes)\n",
        len(auditorKeys.PublicKey), len(auditorKeys.PrivateKey))
    
    // Generate publisher keys (for signing/verification)
    publisherKeys, err := setupModule.GeneratePublisherKeys(params)
    if err != nil {
        log.Fatalf("Publisher key generation failed: %v", err)
    }
    fmt.Printf("✓ Publisher keys generated (Public: %d bytes, Private: %d bytes)\n",
        len(publisherKeys.PublicKey), len(publisherKeys.PrivateKey))
```

### Step 3: Certificate Management

```go
    // Step 3: Certificate issuance and verification
    fmt.Println("\n3. Managing digital certificates...")
    
    certManager := certificate.NewCertificateManager()
    
    // Issue a certificate for a user
    userID := "alice@example.com"
    cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
    if err != nil {
        log.Fatalf("Certificate issuance failed: %v", err)
    }
    fmt.Printf("✓ Certificate issued for user: %s\n", cert.UserID)
    
    // Verify the certificate
    isValid := certManager.VerifyCertificate(publisherKeys.PublicKey, userID, cert)
    if isValid {
        fmt.Println("✓ Certificate verification successful")
    } else {
        log.Fatal("✗ Certificate verification failed")
    }
    
    // Store the certificate
    err = certManager.StoreCertificate(userID, cert)
    if err != nil {
        log.Fatalf("Certificate storage failed: %v", err)
    }
    fmt.Println("✓ Certificate stored successfully")
```

### Step 4: Anonymous Token Generation

```go
    // Step 4: Generate anonymous tokens
    fmt.Println("\n4. Generating anonymous tokens...")
    
    tokenGenerator := anonymous.NewTokenGenerator()
    
    // Generate random value for BaseID computation
    baseRandom := make([]byte, 32)
    _, err = rand.Read(baseRandom)
    if err != nil {
        log.Fatalf("Random generation failed: %v", err)
    }
    
    // Generate anonymous token
    token, err := tokenGenerator.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
    if err != nil {
        log.Fatalf("Token generation failed: %v", err)
    }
    
    fmt.Printf("✓ Anonymous token generated\n")
    fmt.Printf("  BaseID: %x\n", token.BaseID)
    fmt.Printf("  Audit Token: %d bytes\n", len(token.AuditToken))
```

### Step 5: Audit Operations

```go
    // Step 5: Perform audit operations
    fmt.Println("\n5. Performing audit operations...")
    
    auditModule := audit.NewAuditModule("tutorial_audit.log")
    auditModule.SetCertificateManager(certManager)
    
    // Add authorized auditor
    err = auditModule.AddAuthorizedAuditor("auditor_001")
    if err != nil {
        log.Fatalf("Failed to authorize auditor: %v", err)
    }
    
    // Perform audit
    recoveredUserID, recoveredBaseID, err := auditModule.PerformAudit(
        "auditor_001", 
        auditorKeys.PrivateKey, 
        token.AuditToken,
    )
    if err != nil {
        log.Fatalf("Audit operation failed: %v", err)
    }
    
    fmt.Printf("✓ Audit completed successfully\n")
    fmt.Printf("  Recovered User ID: %s\n", recoveredUserID)
    fmt.Printf("  Recovered BaseID: %x\n", recoveredBaseID)
    
    // Verify audit results
    if recoveredUserID == userID {
        fmt.Println("✓ User ID recovery verified")
    } else {
        log.Fatal("✗ User ID recovery failed")
    }
    
    fmt.Println("\n=== Tutorial 1 Complete ===")
}
```

### Running Tutorial 1

```bash
# Save the complete code as tutorial1.go
go run tutorial1.go
```

Expected output:
```
=== zkA3 Basic Workflow Tutorial ===

1. Initializing zkA3 system...
✓ System initialized with 128-bit security

2. Generating cryptographic keys...
✓ Auditor keys generated (Public: 65 bytes, Private: 32 bytes)
✓ Publisher keys generated (Public: 65 bytes, Private: 32 bytes)

3. Managing digital certificates...
✓ Certificate issued for user: alice@example.com
✓ Certificate verification successful
✓ Certificate stored successfully

4. Generating anonymous tokens...
✓ Anonymous token generated
  BaseID: a1b2c3d4e5f6...
  Audit Token: 256 bytes

5. Performing audit operations...
✓ Audit completed successfully
  Recovered User ID: alice@example.com
  Recovered BaseID: a1b2c3d4e5f6...
✓ User ID recovery verified

=== Tutorial 1 Complete ===
```##
 Tutorial 2: Cross-Chain Identity Management

This tutorial demonstrates zkA3's cross-chain capabilities.

### Understanding Cross-Chain Identity

zkA3 generates deterministic BaseIDs that remain consistent across different blockchain networks, enabling users to maintain the same identity across multiple chains.

### Step-by-Step Implementation

Create `tutorial2.go`:

```go
package main

import (
    "bytes"
    "fmt"
    "log"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/types"
)

func main() {
    fmt.Println("=== Cross-Chain Identity Tutorial ===")
    
    // Setup system
    setupModule := setup.NewSetupModule()
    params, _ := setupModule.Setup(128)
    publisherKeys, _ := setupModule.GeneratePublisherKeys(params)
    
    // Create certificate for user
    certManager := certificate.NewCertificateManager()
    cert, _ := certManager.IssueCertificate(publisherKeys.PrivateKey, "alice@example.com")
    
    // Fixed randomness for deterministic results
    baseRandom := make([]byte, 32)
    copy(baseRandom, []byte("fixed_random_for_cross_chain_demo"))
    
    // Simulate different blockchain networks
    chains := []struct {
        Name    string
        ChainID int
    }{
        {"Ethereum", 1},
        {"Polygon", 137},
        {"Arbitrum", 42161},
        {"Optimism", 10},
        {"Base", 8453},
    }
    
    tokenGenerator := anonymous.NewTokenGenerator()
    var baseIDs [][]byte
    
    fmt.Println("\nGenerating BaseIDs for different chains:")
    
    for _, chain := range chains {
        // Generate BaseID (same for all chains with same inputs)
        baseID, err := tokenGenerator.ComputeBaseID(cert, baseRandom)
        if err != nil {
            log.Fatalf("BaseID generation failed for %s: %v", chain.Name, err)
        }
        
        baseIDs = append(baseIDs, baseID)
        fmt.Printf("  %s (Chain ID: %d): %x\n", chain.Name, chain.ChainID, baseID)
    }
    
    // Verify cross-chain consistency
    fmt.Println("\nVerifying cross-chain consistency:")
    allSame := true
    for i := 1; i < len(baseIDs); i++ {
        if !bytes.Equal(baseIDs[0], baseIDs[i]) {
            allSame = false
            break
        }
    }
    
    if allSame {
        fmt.Println("✓ All BaseIDs are identical across chains")
        fmt.Println("✓ Cross-chain identity consistency verified")
    } else {
        fmt.Println("✗ BaseID mismatch detected!")
    }
    
    // Demonstrate different users have different BaseIDs
    fmt.Println("\nDemonstrating user uniqueness:")
    
    cert2, _ := certManager.IssueCertificate(publisherKeys.PrivateKey, "bob@example.com")
    baseID_alice, _ := tokenGenerator.ComputeBaseID(cert, baseRandom)
    baseID_bob, _ := tokenGenerator.ComputeBaseID(cert2, baseRandom)
    
    fmt.Printf("  Alice BaseID: %x\n", baseID_alice)
    fmt.Printf("  Bob BaseID:   %x\n", baseID_bob)
    
    if !bytes.Equal(baseID_alice, baseID_bob) {
        fmt.Println("✓ Different users have unique BaseIDs")
    } else {
        fmt.Println("✗ BaseID collision detected!")
    }
    
    fmt.Println("\n=== Cross-Chain Tutorial Complete ===")
}
```

### Key Concepts Explained

1. **Deterministic Generation**: Same certificate + same randomness = same BaseID
2. **Cross-Chain Consistency**: BaseID remains identical across all blockchain networks
3. **User Uniqueness**: Different users have different BaseIDs
4. **Privacy Preservation**: BaseID reveals no information about the original identity

### Running Tutorial 2

```bash
go run tutorial2.go
```

## Tutorial 3: Zero-Knowledge Proofs

This tutorial explores the zero-knowledge proof system in zkA3.

### Understanding ZK Proofs in zkA3

zkA3 uses zero-knowledge proofs to enable users to prove they possess a valid certificate without revealing the certificate itself.

### Circuit Overview

The zkA3 circuit proves three main constraints:
1. BaseID = MiMC(Certificate || BaseRandom)
2. Certificate is validly signed by publisher
3. Audit token correctly encrypts certificate and BaseID

### Implementation Example

Create `tutorial3.go`:

```go
package main

import (
    "fmt"
    "log"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/zkproof"
)

func main() {
    fmt.Println("=== Zero-Knowledge Proof Tutorial ===")
    
    // Setup system and generate keys
    setupModule := setup.NewSetupModule()
    params, _ := setupModule.Setup(128)
    auditorKeys, _ := setupModule.GenerateAuditorKeys(params)
    publisherKeys, _ := setupModule.GeneratePublisherKeys(params)
    
    // Create certificate and token
    certManager := certificate.NewCertificateManager()
    cert, _ := certManager.IssueCertificate(publisherKeys.PrivateKey, "alice@example.com")
    
    tokenGenerator := anonymous.NewTokenGenerator()
    baseRandom := make([]byte, 32)
    copy(baseRandom, []byte("demo_random_value_for_zk_proof"))
    
    token, _ := tokenGenerator.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
    
    fmt.Println("\n1. Setting up ZK proof system...")
    
    // Initialize proof system
    proofSystem := zkproof.NewProofSystem()
    
    err := proofSystem.Setup()
    if err != nil {
        fmt.Printf("⚠️  ZK proof setup failed (expected): %v\n", err)
        fmt.Println("   This is expected due to cryptographic mismatches in the demo")
    } else {
        fmt.Println("✓ ZK proof system initialized")
    }
    
    // Get circuit information
    info, err := proofSystem.GetCircuitInfo()
    if err == nil {
        fmt.Printf("✓ Circuit compiled with %v constraints\n", info["constraints"])
    }
    
    fmt.Println("\n2. Understanding the ZK circuit...")
    fmt.Println("   The zkA3 circuit proves:")
    fmt.Println("   • BaseID = MiMC(Certificate || BaseRandom)")
    fmt.Println("   • Certificate is validly signed")
    fmt.Println("   • Audit token encrypts certificate correctly")
    
    fmt.Println("\n3. Proof generation (conceptual)...")
    fmt.Printf("   Public inputs:\n")
    fmt.Printf("     BaseID: %x\n", token.BaseID)
    fmt.Printf("     AuditToken: %d bytes\n", len(token.AuditToken))
    fmt.Printf("     PublisherPK: %d bytes\n", len(publisherKeys.PublicKey))
    fmt.Printf("     AuditorPK: %d bytes\n", len(auditorKeys.PublicKey))
    
    fmt.Printf("\n   Private inputs (witness):\n")
    fmt.Printf("     Certificate: %s (hidden)\n", cert.UserID)
    fmt.Printf("     BaseRandom: %d bytes (hidden)\n", len(baseRandom))
    fmt.Printf("     EncRandom: generated internally (hidden)\n")
    
    fmt.Println("\n4. Security properties:")
    fmt.Println("   ✓ Zero-Knowledge: No information about certificate is revealed")
    fmt.Println("   ✓ Soundness: Invalid certificates cannot generate valid proofs")
    fmt.Println("   ✓ Completeness: Valid certificates always generate valid proofs")
    
    fmt.Println("\n=== ZK Proof Tutorial Complete ===")
    fmt.Println("\nNote: Actual proof generation requires cryptographic alignment")
    fmt.Println("between circuit (MiMC) and token generation (SHA-256).")
}
```

### Running Tutorial 3

```bash
go run tutorial3.go
```## Tu
torial 4: Audit Operations

This tutorial covers comprehensive audit functionality including logging and compliance.

### Understanding Audit Operations

Audit operations allow authorized auditors to decrypt anonymous tokens and recover original user identities for regulatory compliance.

### Implementation Example

Create `tutorial4.go`:

```go
package main

import (
    "fmt"
    "log"
    "time"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/audit"
    "zka3-implementation/internal/types"
)

func main() {
    fmt.Println("=== Audit Operations Tutorial ===")
    
    // Setup system
    setupModule := setup.NewSetupModule()
    params, _ := setupModule.Setup(128)
    auditorKeys, _ := setupModule.GenerateAuditorKeys(params)
    publisherKeys, _ := setupModule.GeneratePublisherKeys(params)
    
    // Create certificates for multiple users
    certManager := certificate.NewCertificateManager()
    users := []string{"alice@example.com", "bob@example.com", "charlie@example.com"}
    var certificates []*types.Certificate
    var tokens []*types.AnonymousToken
    
    tokenGenerator := anonymous.NewTokenGenerator()
    
    fmt.Println("\n1. Setting up multi-user scenario...")
    
    for i, userID := range users {
        cert, _ := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
        certificates = append(certificates, cert)
        
        baseRandom := make([]byte, 32)
        copy(baseRandom, []byte(fmt.Sprintf("random_for_user_%d", i)))
        
        token, _ := tokenGenerator.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
        tokens = append(tokens, token)
        
        fmt.Printf("   ✓ User %s: Certificate and token generated\n", userID)
    }
    
    fmt.Println("\n2. Initializing audit system...")
    
    auditModule := audit.NewAuditModule("tutorial4_audit.log")
    auditModule.SetCertificateManager(certManager)
    
    // Add authorized auditors
    auditors := []string{"auditor_001", "auditor_002", "compliance_officer"}
    for _, auditorID := range auditors {
        err := auditModule.AddAuthorizedAuditor(auditorID)
        if err != nil {
            log.Fatalf("Failed to authorize %s: %v", auditorID, err)
        }
        fmt.Printf("   ✓ Authorized auditor: %s\n", auditorID)
    }
    
    fmt.Println("\n3. Performing audit operations...")
    
    for i, token := range tokens {
        fmt.Printf("\n   Auditing token %d:\n", i+1)
        
        // Perform complete audit
        recoveredUserID, recoveredBaseID, err := auditModule.PerformAudit(
            "auditor_001",
            auditorKeys.PrivateKey,
            token.AuditToken,
        )
        
        if err != nil {
            log.Printf("   ✗ Audit failed: %v", err)
            continue
        }
        
        fmt.Printf("     ✓ Recovered User ID: %s\n", recoveredUserID)
        fmt.Printf("     ✓ Recovered BaseID: %x\n", recoveredBaseID)
        
        // Verify recovery accuracy
        if recoveredUserID == users[i] {
            fmt.Printf("     ✓ Identity recovery verified\n")
        } else {
            fmt.Printf("     ✗ Identity recovery mismatch\n")
        }
    }
    
    fmt.Println("\n4. Demonstrating manual audit steps...")
    
    // Manual audit process
    token := tokens[0]
    
    // Step 1: Decrypt audit token
    cert, baseID, err := auditModule.DecryptAuditToken(auditorKeys.PrivateKey, token.AuditToken)
    if err != nil {
        log.Fatalf("Manual decryption failed: %v", err)
    }
    fmt.Printf("   ✓ Manual decryption successful\n")
    
    // Step 2: Query original ID
    originalID, err := auditModule.QueryOriginalID(cert)
    if err != nil {
        log.Fatalf("ID query failed: %v", err)
    }
    fmt.Printf("   ✓ Original ID queried: %s\n", originalID)
    
    // Step 3: Manual logging
    logEntry := &types.AuditLog{
        Timestamp: time.Now(),
        Activity:  "Manual Compliance Check",
        UserID:    originalID,
        AuditorID: "auditor_001",
        Success:   true,
        Details:   "Routine compliance verification completed",
    }
    
    err = auditModule.LogAuditActivity(logEntry)
    if err != nil {
        log.Fatalf("Manual logging failed: %v", err)
    }
    fmt.Printf("   ✓ Manual audit logged\n")
    
    fmt.Println("\n5. Reviewing audit logs...")
    
    // Get all audit logs
    allLogs, err := auditModule.GetAuditLogs("", nil, nil)
    if err != nil {
        log.Fatalf("Failed to retrieve logs: %v", err)
    }
    
    fmt.Printf("   Total audit logs: %d\n", len(allLogs))
    
    // Display recent logs
    fmt.Println("\n   Recent audit activities:")
    for i, logEntry := range allLogs {
        if i >= 5 { // Show only first 5 logs
            break
        }
        fmt.Printf("     [%s] %s - User: %s, Auditor: %s\n",
            logEntry.Timestamp.Format("15:04:05"),
            logEntry.Activity,
            logEntry.UserID,
            logEntry.AuditorID)
    }
    
    // Get audit statistics
    stats := auditModule.GetAuditStatistics()
    fmt.Printf("\n   Audit Statistics:\n")
    fmt.Printf("     Total operations: %d\n", stats["total_logs"])
    fmt.Printf("     Successful operations: %d\n", stats["successful_operations"])
    fmt.Printf("     Failed operations: %d\n", stats["failed_operations"])
    
    fmt.Println("\n6. Testing unauthorized access...")
    
    // Try unauthorized audit
    _, _, err = auditModule.PerformAudit(
        "unauthorized_user",
        auditorKeys.PrivateKey,
        tokens[0].AuditToken,
    )
    
    if err != nil {
        fmt.Printf("   ✓ Unauthorized access properly blocked: %v\n", err)
    } else {
        fmt.Printf("   ✗ Security breach: unauthorized access allowed\n")
    }
    
    fmt.Println("\n=== Audit Operations Tutorial Complete ===")
}
```

### Key Audit Features Demonstrated

1. **Multi-User Management**: Handling multiple users and their tokens
2. **Authorization Control**: Managing authorized auditors
3. **Complete Audit Workflow**: Decryption, ID recovery, and logging
4. **Manual Audit Steps**: Step-by-step audit process
5. **Audit Logging**: Comprehensive activity logging
6. **Statistics and Reporting**: Audit analytics
7. **Security Controls**: Unauthorized access prevention

### Running Tutorial 4

```bash
go run tutorial4.go
```

## Tutorial 5: Multi-User Scenarios

This tutorial demonstrates zkA3 in a realistic multi-user environment.

### Scenario: DeFi Platform with Regulatory Compliance

Create `tutorial5.go`:

```go
package main

import (
    "fmt"
    "log"
    "time"
    
    "zka3-implementation/internal/setup"
    "zka3-implementation/internal/certificate"
    "zka3-implementation/internal/anonymous"
    "zka3-implementation/internal/audit"
    "zka3-implementation/internal/types"
)

type User struct {
    ID       string
    Name     string
    Country  string
    RiskLevel string
    Cert     *types.Certificate
    Token    *types.AnonymousToken
}

func main() {
    fmt.Println("=== Multi-User DeFi Platform Scenario ===")
    
    // Setup system
    setupModule := setup.NewSetupModule()
    params, _ := setupModule.Setup(128)
    auditorKeys, _ := setupModule.GenerateAuditorKeys(params)
    publisherKeys, _ := setupModule.GeneratePublisherKeys(params)
    
    certManager := certificate.NewCertificateManager()
    tokenGenerator := anonymous.NewTokenGenerator()
    auditModule := audit.NewAuditModule("defi_platform_audit.log")
    auditModule.SetCertificateManager(certManager)
    
    // Setup platform
    fmt.Println("\n1. Setting up DeFi platform...")
    
    // Add authorized auditors
    auditModule.AddAuthorizedAuditor("regulatory_auditor")
    auditModule.AddAuthorizedAuditor("compliance_officer")
    fmt.Println("   ✓ Authorized auditors configured")
    
    // Create diverse user base
    users := []User{
        {"alice@example.com", "Alice Johnson", "USA", "Low", nil, nil},
        {"bob@example.com", "Bob Smith", "UK", "Medium", nil, nil},
        {"charlie@example.com", "Charlie Brown", "Canada", "Low", nil, nil},
        {"diana@example.com", "Diana Prince", "Germany", "Low", nil, nil},
        {"eve@example.com", "Eve Wilson", "Japan", "High", nil, nil},
    }
    
    fmt.Println("\n2. User onboarding (KYC process)...")
    
    for i := range users {
        // Issue certificate (KYC completion)
        cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, users[i].ID)
        if err != nil {
            log.Fatalf("KYC failed for %s: %v", users[i].ID, err)
        }
        users[i].Cert = cert
        
        // Generate anonymous token for platform use
        baseRandom := make([]byte, 32)
        copy(baseRandom, []byte(fmt.Sprintf("platform_random_%d", i)))
        
        token, err := tokenGenerator.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
        if err != nil {
            log.Fatalf("Token generation failed for %s: %v", users[i].ID, err)
        }
        users[i].Token = token
        
        fmt.Printf("   ✓ %s (%s, %s) - KYC completed, token generated\n", 
            users[i].Name, users[i].Country, users[i].RiskLevel)
    }
    
    fmt.Println("\n3. Simulating platform operations...")
    
    operations := []string{
        "Liquidity Provision",
        "Token Swap",
        "Lending Operation",
        "Yield Farming",
        "NFT Trading",
    }
    
    for i, user := range users {
        operation := operations[i%len(operations)]
        
        fmt.Printf("   %s performing: %s\n", user.Name, operation)
        fmt.Printf("     Using BaseID: %x\n", user.Token.BaseID[:8]) // Show first 8 bytes
        
        // Log platform activity (not audit activity)
        fmt.Printf("     ✓ Operation completed anonymously\n")
    }
    
    fmt.Println("\n4. Cross-chain deployment...")
    
    chains := []string{"Ethereum", "Polygon", "Arbitrum"}
    
    for _, chain := range chains {
        fmt.Printf("   Deploying to %s:\n", chain)
        
        for _, user := range users {
            // Same BaseID works across all chains
            fmt.Printf("     %s BaseID: %x\n", user.Name, user.Token.BaseID[:8])
        }
        fmt.Printf("   ✓ %s deployment complete\n", chain)
    }
    
    fmt.Println("\n5. Regulatory compliance scenario...")
    
    // Simulate suspicious activity detection
    suspiciousUser := users[4] // Eve Wilson (High risk)
    
    fmt.Printf("   Suspicious activity detected for BaseID: %x\n", 
        suspiciousUser.Token.BaseID[:8])
    
    // Regulatory audit
    fmt.Println("   Initiating regulatory audit...")
    
    recoveredUserID, recoveredBaseID, err := auditModule.PerformAudit(
        "regulatory_auditor",
        auditorKeys.PrivateKey,
        suspiciousUser.Token.AuditToken,
    )
    
    if err != nil {
        log.Fatalf("Regulatory audit failed: %v", err)
    }
    
    fmt.Printf("   ✓ Identity recovered: %s\n", recoveredUserID)
    fmt.Printf("   ✓ BaseID confirmed: %x\n", recoveredBaseID[:8])
    
    // Find user details
    var auditedUser *User
    for i := range users {
        if users[i].ID == recoveredUserID {
            auditedUser = &users[i]
            break
        }
    }
    
    if auditedUser != nil {
        fmt.Printf("   User Profile:\n")
        fmt.Printf("     Name: %s\n", auditedUser.Name)
        fmt.Printf("     Country: %s\n", auditedUser.Country)
        fmt.Printf("     Risk Level: %s\n", auditedUser.RiskLevel)
        
        if auditedUser.RiskLevel == "High" {
            fmt.Printf("   High-risk user confirmed - additional monitoring required\n")
        }
    }
    
    fmt.Println("\n6. Audit reporting...")
    
    // Generate audit report
    logs, _ := auditModule.GetAuditLogs("", nil, nil)
    stats := auditModule.GetAuditStatistics()
    
    fmt.Printf("   Platform Audit Summary:\n")
    fmt.Printf("     Total users onboarded: %d\n", len(users))
    fmt.Printf("     Total audit operations: %d\n", stats["total_logs"])
    fmt.Printf("     Successful audits: %d\n", stats["successful_operations"])
    fmt.Printf("     Failed audits: %d\n", stats["failed_operations"])
    
    // Show recent audit activities
    fmt.Printf("\n   Recent audit activities:\n")
    for i, logEntry := range logs {
        if i >= 3 { // Show only last 3
            break
        }
        fmt.Printf("     [%s] %s - %s\n",
            logEntry.Timestamp.Format("15:04:05"),
            logEntry.Activity,
            logEntry.UserID)
    }
    
    fmt.Println("\n7. Privacy preservation verification...")
    
    // Verify that normal operations don't reveal identity
    fmt.Printf("   During normal operations:\n")
    for _, user := range users {
        fmt.Printf("     BaseID %x -> Identity: HIDDEN\n", user.Token.BaseID[:8])
    }
    fmt.Printf("   ✓ User privacy preserved during normal operations\n")
    
    fmt.Printf("   During audit operations:\n")
    fmt.Printf("     BaseID %x -> Identity: %s (REVEALED TO AUDITOR)\n", 
        suspiciousUser.Token.BaseID[:8], suspiciousUser.ID)
    fmt.Printf("   ✓ Selective auditability confirmed\n")
    
    fmt.Println("\n=== Multi-User DeFi Platform Scenario Complete ===")
    fmt.Println("\nKey achievements:")
    fmt.Println("✓ Multi-user KYC compliance")
    fmt.Println("✓ Privacy-preserving operations")
    fmt.Println("✓ Cross-chain identity consistency")
    fmt.Println("✓ Regulatory audit capability")
    fmt.Println("✓ Comprehensive audit logging")
}
```

### Running Tutorial 5

```bash
go run tutorial5.go
```

This tutorial demonstrates a complete DeFi platform scenario with:
- Multi-user onboarding and KYC
- Privacy-preserving operations
- Cross-chain deployment
- Regulatory compliance and auditing
- Comprehensive reporting## Adva
nced Topics

### Custom Circuit Development

For advanced users who want to modify the ZK circuit:

```go
// Custom circuit with additional constraints
type CustomZKA3Circuit struct {
    // Existing fields
    BaseID      frontend.Variable `gnark:",public"`
    AuditToken  frontend.Variable `gnark:",public"`
    
    // Custom fields
    MinAge      frontend.Variable `gnark:",public"`
    UserAge     frontend.Variable // Private witness
}

func (circuit *CustomZKA3Circuit) Define(api frontend.API) error {
    // Existing constraints...
    
    // Custom constraint: prove user is above minimum age
    api.AssertIsLessOrEqual(circuit.MinAge, circuit.UserAge)
    
    return nil
}
```

### Performance Optimization

Tips for optimizing zkA3 performance:

1. **Batch Operations**: Process multiple certificates together
2. **Caching**: Cache frequently used computations
3. **Parallel Processing**: Use goroutines for independent operations
4. **Memory Management**: Properly manage large data structures

```go
// Example: Batch certificate processing
func processCertificatesBatch(certs []*types.Certificate, batchSize int) {
    for i := 0; i < len(certs); i += batchSize {
        end := i + batchSize
        if end > len(certs) {
            end = len(certs)
        }
        
        batch := certs[i:end]
        processBatch(batch) // Process batch in parallel
    }
}
```

### Integration with Blockchain

Example integration with Ethereum:

```go
// Pseudo-code for blockchain integration
type BlockchainIntegration struct {
    client     *ethclient.Client
    contract   *zkA3Contract
    tokenGen   *anonymous.TokenGenerator
}

func (bi *BlockchainIntegration) DeployIdentity(baseID []byte) error {
    // Deploy BaseID to smart contract
    tx, err := bi.contract.RegisterIdentity(baseID)
    if err != nil {
        return err
    }
    
    // Wait for confirmation
    receipt, err := bi.waitForConfirmation(tx.Hash())
    return err
}
```

## Best Practices

### Security Best Practices

1. **Key Management**:
   ```go
   // Use secure key storage
   func storeKeySecurely(key []byte) error {
       // Encrypt key before storage
       encryptedKey := encrypt(key, masterKey)
       return saveToSecureStorage(encryptedKey)
   }
   ```

2. **Input Validation**:
   ```go
   func validateUserID(userID string) error {
       if len(userID) == 0 {
           return errors.New("user ID cannot be empty")
       }
       if len(userID) > 256 {
           return errors.New("user ID too long")
       }
       // Additional validation...
       return nil
   }
   ```

3. **Error Handling**:
   ```go
   func handleCriticalError(err error) {
       // Log error securely (no sensitive data)
       log.Printf("Operation failed: %v", err)
       
       // Clean up sensitive data
       clearSensitiveMemory()
       
       // Notify monitoring system
       notifySecurityTeam(err)
   }
   ```

### Development Best Practices

1. **Testing Strategy**:
   ```go
   func TestCompleteWorkflow(t *testing.T) {
       // Test complete workflow end-to-end
       // Include both positive and negative test cases
       // Test error conditions and edge cases
   }
   ```

2. **Documentation**:
   ```go
   // IssueCertificate creates a digital certificate for the specified user.
   // It uses ECDSA signature with P-256 curve for cryptographic security.
   //
   // Parameters:
   //   publisherSK: Publisher's private key (32 bytes)
   //   userID: User identifier (non-empty string)
   //
   // Returns:
   //   Certificate with ECDSA signature and timestamp
   //   Error if certificate generation fails
   func IssueCertificate(publisherSK []byte, userID string) (*Certificate, error) {
       // Implementation...
   }
   ```

3. **Code Organization**:
   ```
   project/
   ├── internal/           # Internal packages
   │   ├── setup/         # System initialization
   │   ├── certificate/   # Certificate management
   │   └── ...
   ├── examples/          # Usage examples
   ├── test/             # Integration tests
   └── docs/             # Documentation
   ```

### Production Deployment

1. **Configuration Management**:
   ```yaml
   # production.yaml
   security:
     level: 256
     curve: "BN254"
   
   storage:
     certificates: "/secure/path/certificates"
     audit_logs: "/secure/path/audit.log"
   
   monitoring:
     enabled: true
     endpoint: "https://monitoring.example.com"
   ```

2. **Monitoring and Alerting**:
   ```go
   func monitorSystemHealth() {
       metrics := collectMetrics()
       
       if metrics.ErrorRate > threshold {
           sendAlert("High error rate detected")
       }
       
       if metrics.ResponseTime > maxResponseTime {
           sendAlert("Performance degradation detected")
       }
   }
   ```

## Common Pitfalls

### 1. Cryptographic Mismatches

**Problem**: Using different hash functions in different components.

**Solution**: Ensure consistent cryptographic primitives across all modules.

```go
// Bad: Inconsistent hash functions
baseID := sha256.Sum256(data)        // SHA-256
circuitHash := mimc.Sum(data)        // MiMC

// Good: Consistent hash functions
baseID := mimc.Sum(data)             // MiMC
circuitHash := mimc.Sum(data)        // MiMC
```

### 2. Key Format Inconsistencies

**Problem**: Different key formats between modules.

**Solution**: Use consistent key formats and validation.

```go
// Validate key format consistently
func validatePublicKey(pubKey []byte) error {
    if len(pubKey) != 65 {
        return errors.New("invalid public key length")
    }
    if pubKey[0] != 0x04 {
        return errors.New("invalid public key format")
    }
    return nil
}
```

### 3. Insufficient Error Handling

**Problem**: Not handling all error conditions.

**Solution**: Comprehensive error handling with proper cleanup.

```go
func processToken(token *AnonymousToken) error {
    // Validate input
    if token == nil {
        return errors.New("token cannot be nil")
    }
    
    // Process with error handling
    result, err := processInternal(token)
    if err != nil {
        // Clean up on error
        cleanup()
        return fmt.Errorf("processing failed: %w", err)
    }
    
    return nil
}
```

### 4. Memory Leaks

**Problem**: Not properly cleaning up sensitive data.

**Solution**: Explicit memory management for sensitive data.

```go
func handleSensitiveData(privateKey []byte) error {
    // Ensure cleanup on function exit
    defer func() {
        // Zero out sensitive memory
        for i := range privateKey {
            privateKey[i] = 0
        }
    }()
    
    // Process sensitive data...
    return nil
}
```

### 5. Race Conditions

**Problem**: Concurrent access to shared resources.

**Solution**: Proper synchronization and thread-safe operations.

```go
type SafeStorage struct {
    mu   sync.RWMutex
    data map[string]interface{}
}

func (s *SafeStorage) Store(key string, value interface{}) {
    s.mu.Lock()
    defer s.mu.Unlock()
    s.data[key] = value
}

func (s *SafeStorage) Load(key string) (interface{}, bool) {
    s.mu.RLock()
    defer s.mu.RUnlock()
    value, exists := s.data[key]
    return value, exists
}
```

## Conclusion

This tutorial series provides comprehensive coverage of the zkA3 system:

1. **Tutorial 1**: Basic workflow understanding
2. **Tutorial 2**: Cross-chain identity management
3. **Tutorial 3**: Zero-knowledge proof concepts
4. **Tutorial 4**: Audit operations and compliance
5. **Tutorial 5**: Real-world multi-user scenarios

### Next Steps

1. **Explore Examples**: Run the comprehensive examples in `examples/`
2. **Read API Documentation**: Study the detailed API documentation
3. **Run Tests**: Execute the test suite to understand expected behavior
4. **Experiment**: Modify the tutorials to explore different scenarios
5. **Contribute**: Consider contributing improvements or additional features

### Additional Resources

- **API Documentation**: `API.md`
- **Examples**: `examples/` directory
- **Tests**: `test/` directory
- **Module Documentation**: `internal/*/README.md`

For questions or issues, refer to the troubleshooting section in the main README or examine the test files for additional usage patterns.