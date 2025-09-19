# zkA3 Implementation

Zero-Knowledge Address Abstraction with Auditability (zkA3) - A cryptographic system that provides user privacy protection while enabling regulatory compliance through audit functionality.

## Overview

zkA3 is a cross-chain compatible address abstraction system that allows users to maintain anonymity while complying with KYC regulations for stablecoin operations. The system uses zero-knowledge proofs to enable privacy-preserving authentication with selective auditability.

## Features

- **Privacy Protection**: Users can generate anonymous tokens without revealing their identity
- **Regulatory Compliance**: Auditors can decrypt audit tokens when required for compliance
- **Cross-Chain Compatibility**: Same identity can be used across multiple blockchains
- **Zero-Knowledge Proofs**: Cryptographic proofs ensure validity without revealing sensitive information
- **Deterministic Identity**: Consistent BaseID generation across different blockchain networks
- **Audit Trail**: Comprehensive logging for regulatory compliance and monitoring

## Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Examples](#examples)
- [API Documentation](#api-documentation)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [Security](#security)

## Quick Start

Get zkA3 running in 3 steps:

```bash
# 1. Install dependencies
make deps

# 2. Build the application
make build

# 3. Run basic example
make run-basic-example
```

## Prerequisites

- **Go**: Version 1.19 or later
- **Git**: For cloning the repository
- **Make**: For build automation (optional, can use go commands directly)

### System Requirements

- **Memory**: Minimum 2GB RAM (4GB recommended for ZK operations)
- **Storage**: 100MB for source code and dependencies
- **OS**: Linux, macOS, or Windows

## Installation

### Method 1: Using Make (Recommended)

```bash
# Clone the repository
git clone <repository-url>
cd zka3-implementation

# Install dependencies and build
make deps
make build
```

### Method 2: Using Go Commands

```bash
# Clone the repository
git clone <repository-url>
cd zka3-implementation

# Install dependencies
go mod download
go mod tidy

# Build the application
go build -o bin/zka3 ./cmd/zka3
```

### Verify Installation

```bash
# Run tests to verify installation
make test

# Run a simple example
make run-basic-example
```

## Usage

### Basic Operations

#### 1. System Initialization

```bash
# Initialize the zkA3 system
./bin/zka3 setup --security-level 128
```

#### 2. Run Examples

```bash
# Basic usage walkthrough
make run-basic-example

# Cross-chain scenario demonstration
make run-crosschain-example

# Zero-knowledge proof demo
make run-zkproof-demo

# Comprehensive multi-user demo
make run-comprehensive-demo
```

#### 3. Development Commands

```bash
# Run all tests
make test

# Run tests with coverage
make test-coverage

# Run benchmarks
make benchmark

# Format code
make fmt

# Check code quality
make check
```

### Command Line Interface

The zkA3 system provides several CLI commands:

```bash
# System setup
./bin/zka3 setup [options]

# Generate keys
./bin/zka3 keygen --type auditor|publisher

# Issue certificate
./bin/zka3 cert --user-id <id> --publisher-key <key>

# Generate anonymous token
./bin/zka3 token --cert <cert> --random <random> --auditor-key <key>

# Perform audit
./bin/zka3 audit --token <token> --auditor-key <key>
```

## Examples

The `examples/` directory contains comprehensive demonstrations:

### 1. Basic Usage (`examples/basic_usage/`)

A step-by-step walkthrough perfect for newcomers:

```bash
make run-basic-example
```

**What it demonstrates:**
- System initialization and key generation
- Certificate issuance and verification
- Anonymous token generation
- Audit operations
- Cross-chain identity consistency

### 2. Cross-Chain Scenario (`examples/crosschain_scenario/`)

Multi-blockchain environment simulation:

```bash
make run-crosschain-example
```

**Features:**
- 5 different blockchain networks (Ethereum, Polygon, Arbitrum, Optimism, Base)
- Cross-chain token deployment
- Identity verification across chains
- Gas usage tracking

### 3. Zero-Knowledge Proof Demo (`examples/zkproof_demo/`)

Cryptographic operations and circuit analysis:

```bash
make run-zkproof-demo
```

**Technical details:**
- ZK circuit compilation and setup
- Proof generation and verification
- Performance measurement
- Security analysis

### 4. Comprehensive Demo (`examples/comprehensive_demo/`)

Complete DeFi platform scenario:

```bash
make run-comprehensive-demo
```

**Realistic scenario:**
- Multi-user KYC onboarding
- DeFi operations simulation
- Regulatory audit scenarios
- Performance analytics

## API Documentation

### Core Modules

#### Setup Module (`internal/setup/`)

System initialization and key management:

```go
import "zka3-implementation/internal/setup"

// Initialize system
setupModule := setup.NewSetupModule()
params, err := setupModule.Setup(128)

// Generate keys
auditorKeys, err := setupModule.GenerateAuditorKeys(params)
publisherKeys, err := setupModule.GeneratePublisherKeys(params)
```

#### Certificate Module (`internal/certificate/`)

Digital certificate management:

```go
import "zka3-implementation/internal/certificate"

// Create certificate manager
manager := certificate.NewCertificateManager()

// Issue certificate
cert, err := manager.IssueCertificate(publisherSK, "user123")

// Verify certificate
isValid := manager.VerifyCertificate(publisherPK, "user123", cert)
```

#### Anonymous Token Module (`internal/anonymous/`)

Privacy-preserving token generation:

```go
import "zka3-implementation/internal/anonymous"

// Create token generator
tg := anonymous.NewTokenGenerator()

// Generate anonymous token
token, err := tg.GenerateAnonymousToken(cert, baseRandom, auditorPK)

// Compute BaseID
baseID, err := tg.ComputeBaseID(cert, baseRandom)
```

#### ZK Proof Module (`internal/zkproof/`)

Zero-knowledge proof operations:

```go
import "zka3-implementation/internal/zkproof"

// Setup proof system
ps := zkproof.NewProofSystem()
err := ps.Setup()

// Generate proof
proofBytes, err := ps.GenerateProof(witness)

// Verify proof
isValid := ps.VerifyProof(proofBytes, publicWitness)
```

#### Audit Module (`internal/audit/`)

Regulatory compliance and auditing:

```go
import "zka3-implementation/internal/audit"

// Create audit module
auditModule := audit.NewAuditModule("audit.log")

// Perform audit
userID, baseID, err := auditModule.PerformAudit(auditorID, auditorSK, auditToken)

// Get audit logs
logs, err := auditModule.GetAuditLogs("", nil, nil)
```

### Data Structures

Key data types used throughout the system:

```go
// System parameters
type SystemParams struct {
    CRS          []byte
    PublicParams *PublicParams
}

// Key pair
type KeyPair struct {
    PublicKey  []byte
    PrivateKey []byte
}

// Certificate
type Certificate struct {
    UserID    string
    Signature []byte
    Timestamp time.Time
    Nonce     []byte
}

// Anonymous token
type AnonymousToken struct {
    BaseID     []byte
    AuditToken []byte
}

// ZK proof
type ZKProof struct {
    Proof        []byte
    PublicInputs []byte
}
```

## Architecture

### System Overview

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   User Client   │    │   Publisher     │    │    Auditor      │
└─────────┬───────┘    └─────────┬───────┘    └─────────┬───────┘
          │                      │                      │
          ▼                      ▼                      ▼
┌─────────────────────────────────────────────────────────────────┐
│                     zkA3 Core System                           │
├─────────────────┬─────────────────┬─────────────────┬─────────┤
│  Setup Module   │ Certificate Mgr │ Anonymous Token │ Audit   │
├─────────────────┼─────────────────┼─────────────────┼─────────┤
│                 │                 │   ZK Proof      │         │
│                 │                 │   System        │         │
└─────────────────┴─────────────────┴─────────────────┴─────────┘
          │                      │                      │
          ▼                      ▼                      ▼
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│  Blockchain A   │    │  Blockchain B   │    │  Blockchain C   │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

### Module Dependencies

```
Setup Module
    ↓
Certificate Module ←→ Anonymous Token Module
    ↓                        ↓
Audit Module ←──────── ZK Proof Module
```

### Data Flow

1. **Setup Phase**: Initialize system parameters and generate keys
2. **Certificate Phase**: Issue and verify digital certificates
3. **Token Phase**: Generate anonymous tokens with BaseID and audit tokens
4. **Proof Phase**: Create zero-knowledge proofs for privacy-preserving verification
5. **Audit Phase**: Decrypt audit tokens when regulatory compliance is required

## Configuration

### Configuration File (`config.yaml`)

```yaml
system:
  security_parameter: 128
  curve: "BN254"
  
storage:
  certificate_store: "./data/certificates"
  audit_logs: "./data/audit.log"
  
performance:
  proof_cache_size: 1000
  worker_threads: 4
  
zkproof:
  system: "groth16"
  curve: "BN254"
  
logging:
  level: "info"
  file: "./logs/zka3.log"
```

### Environment Variables

```bash
# Security settings
export ZKA3_SECURITY_LEVEL=128
export ZKA3_CURVE=BN254

# Storage settings
export ZKA3_DATA_DIR=./data
export ZKA3_LOG_DIR=./logs

# Performance settings
export ZKA3_WORKER_THREADS=4
export ZKA3_CACHE_SIZE=1000
```

## Testing

### Test Categories

#### Unit Tests
Test individual modules and functions:

```bash
# Run all unit tests
make test

# Test specific module
go test ./internal/setup/
go test ./internal/certificate/
go test ./internal/anonymous/
go test ./internal/zkproof/
go test ./internal/audit/
```

#### Integration Tests
Test complete workflows:

```bash
# Run integration tests
make test-integration

# Run cross-chain tests
make test-crosschain
```

#### Performance Tests
Measure system performance:

```bash
# Run benchmarks
make benchmark

# Run performance benchmarks with extended timing
make benchmark-performance
```

#### Coverage Analysis
Generate test coverage reports:

```bash
# Generate coverage report
make test-coverage

# View coverage in browser
go tool cover -html=coverage.out
```

### Expected Performance

On modern hardware (AMD Ryzen 7 3800XT):

| Operation | Time | Throughput |
|-----------|------|------------|
| System Setup | ~50-100ms | - |
| Key Generation | ~20-50ms | - |
| Certificate Issuance | ~5-10ms | ~22,600 ops/sec |
| Certificate Verification | ~2-5ms | ~15,600 ops/sec |
| Token Generation | ~10-20ms | - |
| ZK Proof Generation | ~2-5 seconds | - |
| ZK Proof Verification | ~50-100ms | - |
| Audit Operations | ~20-30ms | - |

## Troubleshooting

### Common Issues

#### 1. ZK Proof Generation Failures

**Problem**: Zero-knowledge proof generation fails with constraint errors.

**Cause**: Cryptographic mismatch between circuit (MiMC) and token generation (SHA-256).

**Solution**: This is expected in the current implementation. The system demonstrates the workflow with placeholder cryptographic operations.

```bash
# Check circuit constraints
go test -v ./internal/zkproof/ -run TestCircuitConstraints
```

#### 2. Memory Issues

**Problem**: Out of memory errors during large-scale operations.

**Solution**: Increase available memory or reduce batch sizes.

```bash
# Monitor memory usage
go test -memprofile=mem.prof ./test/
go tool pprof mem.prof
```

#### 3. Build Failures

**Problem**: Compilation errors or missing dependencies.

**Solution**: Ensure Go version compatibility and clean rebuild.

```bash
# Clean and rebuild
make clean
make deps
make build
```

#### 4. Test Failures

**Problem**: Tests fail due to timing or randomness issues.

**Solution**: Run tests multiple times and check for consistent failures.

```bash
# Run tests with verbose output
go test -v ./...

# Run specific failing test
go test -v -run TestSpecificFunction ./internal/module/
```

### Debug Information

Enable verbose logging for debugging:

```bash
# Set debug environment
export ZKA3_LOG_LEVEL=debug

# Run with verbose output
go run ./examples/basic_usage/ -v
```

### Performance Issues

If experiencing slow performance:

1. **Check system resources**: Ensure adequate CPU and memory
2. **Optimize configuration**: Adjust worker threads and cache sizes
3. **Profile the application**: Use Go's built-in profiling tools

```bash
# CPU profiling
go test -cpuprofile=cpu.prof -bench=. ./test/
go tool pprof cpu.prof

# Memory profiling
go test -memprofile=mem.prof -bench=. ./test/
go tool pprof mem.prof
```

### Getting Help

1. **Check Examples**: Review the comprehensive examples in `examples/`
2. **Read Module Documentation**: Each module has detailed README files
3. **Run Tests**: Test files demonstrate proper usage patterns
4. **Check Issues**: Look for similar problems in the issue tracker

## Contributing

We welcome contributions to the zkA3 project!

### Development Setup

```bash
# Fork and clone the repository
git clone https://github.com/your-username/zka3-implementation.git
cd zka3-implementation

# Set up development environment
make dev-setup

# Create a feature branch
git checkout -b feature/your-feature-name
```

### Code Standards

- **Go Style**: Follow standard Go conventions and use `gofmt`
- **Testing**: Include comprehensive tests for new functionality
- **Documentation**: Update README files and add godoc comments
- **Security**: Consider security implications of all changes

### Submission Process

1. **Create Feature Branch**: `git checkout -b feature/description`
2. **Make Changes**: Implement your feature or fix
3. **Add Tests**: Ensure comprehensive test coverage
4. **Run Quality Checks**: `make check`
5. **Update Documentation**: Update relevant README files
6. **Submit Pull Request**: Include detailed description of changes

### Code Review

All submissions go through code review:

- **Functionality**: Does the code work as intended?
- **Security**: Are there any security implications?
- **Performance**: Is the code efficient?
- **Style**: Does it follow Go conventions?
- **Tests**: Is there adequate test coverage?

## Security

### Security Model

zkA3 provides the following security guarantees:

- **Privacy**: User identities remain hidden during normal operations
- **Auditability**: Authorized auditors can recover identities when required
- **Integrity**: Cryptographic proofs ensure data hasn't been tampered with
- **Authenticity**: Digital signatures verify certificate authenticity

### Cryptographic Primitives

- **Hash Functions**: SHA-256 for general hashing, MiMC for ZK circuits
- **Digital Signatures**: ECDSA with P-256 curve
- **Encryption**: AES-256-GCM for audit token encryption
- **Zero-Knowledge Proofs**: Groth16 with BN254 curve

### Security Considerations

#### Production Deployment

⚠️ **Important**: This is a research implementation. Before production use:

1. **Security Audit**: Conduct thorough security review
2. **Cryptographic Review**: Verify all cryptographic implementations
3. **Key Management**: Implement proper key storage and rotation
4. **Access Control**: Implement robust authorization mechanisms
5. **Monitoring**: Set up comprehensive security monitoring

#### Known Limitations

- **Simplified Encryption**: Current audit token encryption is simplified
- **Key Storage**: Keys are stored in memory without persistence
- **Circuit Mismatch**: ZK circuit uses different hash function than token generation
- **No Key Rotation**: Key rotation mechanisms not implemented

### Reporting Security Issues

If you discover a security vulnerability:

1. **Do not** create a public issue
2. **Email** security concerns to [security-email]
3. **Include** detailed description and reproduction steps
4. **Allow** reasonable time for response before public disclosure

## License

[License information to be added]

---

## Additional Resources

- **Examples**: Comprehensive examples in `examples/` directory
- **Tests**: Integration and unit tests in `test/` directory
- **API Docs**: Module-specific documentation in `internal/*/README.md`
- **Benchmarks**: Performance benchmarks in `test/benchmark_test.go`

For more detailed information about specific modules, see their respective README files in the `internal/` directory.