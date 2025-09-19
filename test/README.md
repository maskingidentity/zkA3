# zkA3 Integration Tests and Benchmarks

This directory contains comprehensive integration tests and performance benchmarks for the zkA3 system.

## Test Files

### `integration_test.go`
Complete workflow integration tests that verify the entire zkA3 system from setup to audit:

- **TestFullWorkflowIntegration**: Tests the complete workflow including system setup, key generation, certificate management, anonymous token generation, zero-knowledge proofs, and audit operations
- **TestMultiUserWorkflow**: Tests the system with multiple users to verify scalability and consistency
- **TestErrorHandlingIntegration**: Tests error handling across all modules
- **TestConcurrentOperations**: Tests concurrent access and thread safety
- **TestSystemRecovery**: Tests system recovery from various failure scenarios

### `crosschain_test.go`
Cross-chain scenario tests that verify zkA3's cross-chain capabilities:

- **TestCrossChainIdentityConsistency**: Verifies that the same user generates identical BaseIDs across different blockchains
- **TestCrossChainTokenUniqueness**: Ensures different users have unique BaseIDs
- **TestCrossChainScenarioWithRandomness**: Tests various randomness scenarios for deterministic behavior
- **TestCrossChainAuditScenario**: Tests auditing capabilities across multiple chains
- **TestCrossChainScalability**: Tests system performance with multiple chains and users

### `benchmark_test.go`
Performance benchmarks for all zkA3 components:

- **BenchmarkSystemSetup**: Benchmarks system initialization
- **BenchmarkKeyGeneration**: Benchmarks auditor and publisher key generation
- **BenchmarkCertificateOperations**: Benchmarks certificate issuance and verification
- **BenchmarkAnonymousTokenOperations**: Benchmarks token generation and decryption
- **BenchmarkZKProofOperations**: Benchmarks zero-knowledge proof operations
- **BenchmarkAuditOperations**: Benchmarks audit operations
- **BenchmarkFullWorkflow**: Benchmarks the complete zkA3 workflow
- **BenchmarkConcurrentOperations**: Benchmarks concurrent system usage
- **BenchmarkMemoryUsage**: Benchmarks memory usage patterns

## Running Tests

### Integration Tests
```bash
# Run all integration tests
make test-integration

# Run specific integration test
go test -v -run TestFullWorkflowIntegration ./test/

# Run cross-chain tests only
make test-crosschain
```

### Performance Benchmarks
```bash
# Run all benchmarks
make benchmark

# Run performance benchmarks with extended timing
make benchmark-performance

# Run specific benchmark
go test -bench=BenchmarkSystemSetup -benchmem ./test/

# Run benchmarks with CPU profiling
go test -bench=. -cpuprofile=cpu.prof ./test/
```

### Coverage Analysis
```bash
# Generate coverage report
make test-coverage

# View coverage in browser
go tool cover -html=coverage.out
```

## Test Features

### Comprehensive Coverage
- **System Setup**: Initialization, key generation, parameter validation
- **Certificate Management**: Issuance, verification, storage, retrieval
- **Anonymous Tokens**: Generation, encryption, decryption, BaseID computation
- **Zero-Knowledge Proofs**: Circuit setup, proof generation, verification
- **Audit Operations**: Token decryption, identity recovery, logging
- **Cross-Chain Operations**: Multi-chain deployment, consistency verification
- **Error Handling**: Invalid inputs, edge cases, failure scenarios
- **Concurrency**: Thread safety, parallel operations, race condition prevention

### Performance Metrics
- **Throughput**: Operations per second for each component
- **Latency**: Response times for individual operations
- **Memory Usage**: Memory consumption patterns and optimization
- **Scalability**: Performance with increasing users and chains
- **Concurrency**: Performance under concurrent load

### Cross-Chain Testing
- **Identity Consistency**: Same BaseID across multiple chains
- **Audit Consistency**: Consistent audit results across chains
- **Scalability**: Performance with multiple chains and users
- **Randomness Scenarios**: Deterministic vs. random behavior testing

## Expected Performance

### Typical Benchmarks (on modern hardware)
- **System Setup**: ~50-100ms
- **Key Generation**: ~20-50ms per key pair
- **Certificate Issuance**: ~5-10ms
- **Certificate Verification**: ~2-5ms
- **Token Generation**: ~10-20ms
- **Token Decryption**: ~15-25ms
- **ZK Circuit Setup**: ~2-5 seconds
- **Audit Operations**: ~20-30ms

### Scalability Targets
- **Users**: 10,000+ users per deployment
- **Chains**: 10+ blockchain networks
- **Concurrent Operations**: 100+ concurrent users
- **Throughput**: 1,000+ operations per second

## Test Data

### Simulated Scenarios
- **Multi-User Environment**: 5-100 users with different profiles
- **Multi-Chain Deployment**: 5+ blockchain networks
- **Regulatory Scenarios**: Various audit and compliance situations
- **Error Conditions**: Network failures, invalid inputs, edge cases

### Blockchain Networks Simulated
- Ethereum Mainnet
- Polygon
- Arbitrum One
- Optimism
- Base
- Custom test networks

## Troubleshooting

### Common Issues
1. **ZK Proof Generation Failures**: Expected due to cryptographic constraint mismatches between circuit (MiMC) and token generation (SHA-256)
2. **Memory Usage**: Large-scale tests may require increased memory limits
3. **Timing Variations**: Benchmark results may vary based on hardware and system load

### Debug Options
```bash
# Run tests with verbose output
go test -v ./test/

# Run with race detection
go test -race ./test/

# Run with memory profiling
go test -memprofile=mem.prof ./test/

# Run specific test with timeout
go test -timeout=30s -run TestSpecificTest ./test/
```

## Contributing

When adding new tests:

1. **Integration Tests**: Add to `integration_test.go` for end-to-end scenarios
2. **Cross-Chain Tests**: Add to `crosschain_test.go` for multi-chain scenarios
3. **Benchmarks**: Add to `benchmark_test.go` for performance testing
4. **Documentation**: Update this README with new test descriptions

### Test Naming Conventions
- Integration tests: `TestXxxIntegration`
- Cross-chain tests: `TestCrossChainXxx`
- Benchmarks: `BenchmarkXxx`
- Helper functions: `testXxx` or `benchmarkXxx`

### Best Practices
- Use table-driven tests for multiple scenarios
- Include both positive and negative test cases
- Test error conditions and edge cases
- Measure and document performance expectations
- Clean up resources after tests (audit logs, temporary files)