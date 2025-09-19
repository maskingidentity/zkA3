package test

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/audit"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/setup"
	"zka3-implementation/internal/types"
	"zka3-implementation/internal/zkproof"
)

// BenchmarkSystemSetup benchmarks the system initialization
func BenchmarkSystemSetup(b *testing.B) {
	setupModule := setup.NewSetupModule()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := setupModule.Setup(128)
		if err != nil {
			b.Fatalf("Setup failed: %v", err)
		}
	}
}

// BenchmarkKeyGeneration benchmarks key generation operations
func BenchmarkKeyGeneration(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	b.Run("AuditorKeys", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := setupModule.GenerateAuditorKeys(params)
			if err != nil {
				b.Fatalf("Auditor key generation failed: %v", err)
			}
		}
	})

	b.Run("PublisherKeys", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := setupModule.GeneratePublisherKeys(params)
			if err != nil {
				b.Fatalf("Publisher key generation failed: %v", err)
			}
		}
	})
}

// BenchmarkCertificateOperations benchmarks certificate issuance and verification
func BenchmarkCertificateOperations(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()

	b.Run("IssueCertificate", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			userID := fmt.Sprintf("benchmark_user_%d", i)
			_, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
			if err != nil {
				b.Fatalf("Certificate issuance failed: %v", err)
			}
		}
	})

	// Pre-generate certificates for verification benchmark
	certs := make([]*types.Certificate, 1000)
	userIDs := make([]string, 1000)
	for i := 0; i < 1000; i++ {
		userID := fmt.Sprintf("verify_user_%d", i)
		cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
		if err != nil {
			b.Fatalf("Certificate generation failed: %v", err)
		}
		certs[i] = cert
		userIDs[i] = userID
	}

	b.Run("VerifyCertificate", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			idx := i % 1000
			isValid := certManager.VerifyCertificate(publisherKeys.PublicKey, userIDs[idx], certs[idx])
			if !isValid {
				b.Fatalf("Certificate verification failed for index %d", idx)
			}
		}
	})
}

// BenchmarkAnonymousTokenOperations benchmarks anonymous token generation
func BenchmarkAnonymousTokenOperations(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	// Pre-generate certificate
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, "benchmark_user")
	if err != nil {
		b.Fatalf("Certificate generation failed: %v", err)
	}

	b.Run("GenerateAnonymousToken", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			_, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
			if err != nil {
				b.Fatalf("Token generation failed: %v", err)
			}
		}
	})

	// Pre-generate tokens for decryption benchmark
	tokens := make([][]byte, 1000)
	for i := 0; i < 1000; i++ {
		baseRandom := make([]byte, 32)
		rand.Read(baseRandom)

		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			b.Fatalf("Token generation failed: %v", err)
		}
		tokens[i] = token.AuditToken
	}

	b.Run("DecryptAuditToken", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			idx := i % 1000
			_, _, err := tokenGen.DecryptAuditToken(auditorKeys.PrivateKey, tokens[idx])
			if err != nil {
				b.Fatalf("Token decryption failed: %v", err)
			}
		}
	})

	b.Run("ComputeBaseID", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			_, err := tokenGen.ComputeBaseID(cert, baseRandom)
			if err != nil {
				b.Fatalf("BaseID computation failed: %v", err)
			}
		}
	})
}

// BenchmarkZKProofOperations benchmarks zero-knowledge proof operations
func BenchmarkZKProofOperations(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	b.Run("ProofSystemSetup", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			ps := zkproof.NewProofSystem()
			err := ps.Setup()
			if err != nil {
				b.Fatalf("Proof system setup failed: %v", err)
			}
		}
	})

	// Setup proof system for other benchmarks
	ps := zkproof.NewProofSystem()
	err = ps.Setup()
	if err != nil {
		b.Fatalf("Proof system setup failed: %v", err)
	}

	// Pre-generate test data
	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, "benchmark_user")
	if err != nil {
		b.Fatalf("Certificate generation failed: %v", err)
	}

	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		b.Fatalf("Token generation failed: %v", err)
	}

	zkCert := &zkproof.Certificate{
		UserID:    cert.UserID,
		Signature: cert.Signature,
		Timestamp: cert.Timestamp,
		Nonce:     cert.Nonce,
	}

	zkToken := &zkproof.AnonymousToken{
		BaseID:     token.BaseID,
		AuditToken: token.AuditToken,
	}

	encRandom := make([]byte, 32)
	rand.Read(encRandom)

	b.Run("ValidateProofInputs", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			err := zkproof.ValidateProofInputs(
				zkCert,
				baseRandom,
				publisherKeys.PublicKey,
				auditorKeys.PublicKey,
				zkToken,
				encRandom,
			)
			if err != nil {
				b.Fatalf("Input validation failed: %v", err)
			}
		}
	})

	b.Run("HashCertificate", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = zkproof.HashCertificate(zkCert)
		}
	})

	b.Run("BytesToFieldElement", func(b *testing.B) {
		testData := make([]byte, 32)
		rand.Read(testData)

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = zkproof.BytesToFieldElement(testData)
		}
	})
}

// BenchmarkAuditOperations benchmarks audit operations
func BenchmarkAuditOperations(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()
	auditModule := audit.NewAuditModule("benchmark_audit.log")
	auditModule.SetCertificateManager(certManager)
	auditModule.AddAuthorizedAuditor("benchmark_auditor")

	// Pre-generate test data
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, "benchmark_user")
	if err != nil {
		b.Fatalf("Certificate generation failed: %v", err)
	}

	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		b.Fatalf("Token generation failed: %v", err)
	}

	b.Run("DecryptAuditToken", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, err := auditModule.DecryptAuditToken(auditorKeys.PrivateKey, token.AuditToken)
			if err != nil {
				b.Fatalf("Audit token decryption failed: %v", err)
			}
		}
	})

	b.Run("PerformAudit", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, err := auditModule.PerformAudit("benchmark_auditor", auditorKeys.PrivateKey, token.AuditToken)
			if err != nil {
				b.Fatalf("Audit operation failed: %v", err)
			}
		}
	})

	// Clean up
	auditModule.ClearAuditLogs()
}

// BenchmarkFullWorkflow benchmarks the complete zkA3 workflow
func BenchmarkFullWorkflow(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// System setup
		setupModule := setup.NewSetupModule()
		params, err := setupModule.Setup(128)
		if err != nil {
			b.Fatalf("Setup failed: %v", err)
		}

		// Key generation
		auditorKeys, err := setupModule.GenerateAuditorKeys(params)
		if err != nil {
			b.Fatalf("Key generation failed: %v", err)
		}

		publisherKeys, err := setupModule.GeneratePublisherKeys(params)
		if err != nil {
			b.Fatalf("Key generation failed: %v", err)
		}

		// Certificate operations
		certManager := certificate.NewCertificateManager()
		userID := fmt.Sprintf("workflow_user_%d", i)
		cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
		if err != nil {
			b.Fatalf("Certificate issuance failed: %v", err)
		}

		// Token generation
		tokenGen := anonymous.NewTokenGenerator()
		baseRandom := make([]byte, 32)
		rand.Read(baseRandom)

		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			b.Fatalf("Token generation failed: %v", err)
		}

		// Audit operation
		auditModule := audit.NewAuditModule(fmt.Sprintf("workflow_audit_%d.log", i))
		auditModule.SetCertificateManager(certManager)
		auditModule.AddAuthorizedAuditor("workflow_auditor")

		_, _, err = auditModule.PerformAudit("workflow_auditor", auditorKeys.PrivateKey, token.AuditToken)
		if err != nil {
			b.Fatalf("Audit failed: %v", err)
		}

		// Clean up
		auditModule.ClearAuditLogs()
	}
}

// BenchmarkConcurrentOperations benchmarks concurrent system usage
func BenchmarkConcurrentOperations(b *testing.B) {
	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			userID := fmt.Sprintf("concurrent_user_%d_%d", b.N, i)

			// Certificate issuance
			cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
			if err != nil {
				b.Fatalf("Certificate issuance failed: %v", err)
			}

			// Token generation
			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			_, err = tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
			if err != nil {
				b.Fatalf("Token generation failed: %v", err)
			}

			i++
		}
	})
}

// BenchmarkMemoryUsage benchmarks memory usage patterns
func BenchmarkMemoryUsage(b *testing.B) {
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	b.Run("LargeScale", func(b *testing.B) {
		b.ResetTimer()

		// Generate many certificates and tokens
		for i := 0; i < b.N; i++ {
			userID := fmt.Sprintf("memory_user_%d", i)

			cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
			if err != nil {
				b.Fatalf("Certificate issuance failed: %v", err)
			}

			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			_, err = tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
			if err != nil {
				b.Fatalf("Token generation failed: %v", err)
			}

			// Periodically check memory usage
			if i%1000 == 0 {
				b.Logf("Processed %d operations", i)
			}
		}
	})
}

// Performance test that measures actual timing
func TestPerformanceMetrics(t *testing.T) {
	t.Log("Performance Metrics Test")
	t.Log("========================")

	// Setup timing
	start := time.Now()
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	setupTime := time.Since(start)
	t.Logf("System Setup: %v", setupTime)

	// Key generation timing
	start = time.Now()
	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}
	auditorKeyTime := time.Since(start)

	start = time.Now()
	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}
	publisherKeyTime := time.Since(start)
	t.Logf("Auditor Key Generation: %v", auditorKeyTime)
	t.Logf("Publisher Key Generation: %v", publisherKeyTime)

	// Certificate operations timing
	certManager := certificate.NewCertificateManager()

	start = time.Now()
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, "performance_user")
	if err != nil {
		t.Fatalf("Certificate issuance failed: %v", err)
	}
	certIssueTime := time.Since(start)

	start = time.Now()
	isValid := certManager.VerifyCertificate(publisherKeys.PublicKey, "performance_user", cert)
	certVerifyTime := time.Since(start)
	if !isValid {
		t.Fatal("Certificate verification failed")
	}
	t.Logf("Certificate Issuance: %v", certIssueTime)
	t.Logf("Certificate Verification: %v", certVerifyTime)

	// Token operations timing
	tokenGen := anonymous.NewTokenGenerator()
	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	start = time.Now()
	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Token generation failed: %v", err)
	}
	tokenGenTime := time.Since(start)

	start = time.Now()
	_, _, err = tokenGen.DecryptAuditToken(auditorKeys.PrivateKey, token.AuditToken)
	if err != nil {
		t.Fatalf("Token decryption failed: %v", err)
	}
	tokenDecryptTime := time.Since(start)
	t.Logf("Token Generation: %v", tokenGenTime)
	t.Logf("Token Decryption: %v", tokenDecryptTime)

	// ZK Proof system timing
	start = time.Now()
	ps := zkproof.NewProofSystem()
	err = ps.Setup()
	if err != nil {
		t.Fatalf("Proof system setup failed: %v", err)
	}
	proofSetupTime := time.Since(start)
	t.Logf("ZK Proof System Setup: %v", proofSetupTime)

	// Overall performance summary
	totalTime := setupTime + auditorKeyTime + publisherKeyTime + certIssueTime +
		certVerifyTime + tokenGenTime + tokenDecryptTime + proofSetupTime

	t.Logf("Total Operation Time: %v", totalTime)
	t.Logf("Average Operation Time: %v", totalTime/8)
}
