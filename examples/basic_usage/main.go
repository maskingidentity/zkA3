package main

import (
	"crypto/rand"
	"fmt"
	"log"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/audit"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/setup"
)

// BasicUsageExample demonstrates the basic usage of the zkA3 system
// This example shows the complete workflow from setup to audit
func main() {
	fmt.Println("🚀 zkA3 Basic Usage Example")
	fmt.Println("===========================")

	// Step 1: System Initialization
	fmt.Println("\n📋 Step 1: System Initialization")
	setupModule := setup.NewSetupModule()

	fmt.Println("Initializing system with 128-bit security parameter...")
	params, err := setupModule.Setup(128)
	if err != nil {
		log.Fatalf("❌ System setup failed: %v", err)
	}
	fmt.Printf("✅ System initialized (CRS size: %d bytes)\n", len(params.CRS))

	// Step 2: Key Generation
	fmt.Println("\n🔑 Step 2: Key Generation")

	fmt.Println("Generating auditor keys...")
	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		log.Fatalf("❌ Auditor key generation failed: %v", err)
	}
	fmt.Printf("✅ Auditor keys generated (PK: %d bytes, SK: %d bytes)\n",
		len(auditorKeys.PublicKey), len(auditorKeys.PrivateKey))

	fmt.Println("Generating publisher keys...")
	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		log.Fatalf("❌ Publisher key generation failed: %v", err)
	}
	fmt.Printf("✅ Publisher keys generated (PK: %d bytes, SK: %d bytes)\n",
		len(publisherKeys.PublicKey), len(publisherKeys.PrivateKey))

	// Step 3: Certificate Management
	fmt.Println("\n📜 Step 3: Certificate Management")
	certManager := certificate.NewCertificateManager()

	userID := "alice@example.com"
	fmt.Printf("Issuing certificate for user: %s\n", userID)

	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
	if err != nil {
		log.Fatalf("❌ Certificate issuance failed: %v", err)
	}
	fmt.Printf("✅ Certificate issued (signature: %d bytes)\n", len(cert.Signature))

	// Verify the certificate
	fmt.Println("Verifying certificate...")
	isValid := certManager.VerifyCertificate(publisherKeys.PublicKey, userID, cert)
	if !isValid {
		log.Fatal("❌ Certificate verification failed")
	}
	fmt.Println("✅ Certificate verified successfully")

	// Step 4: Anonymous Token Generation
	fmt.Println("\n🎭 Step 4: Anonymous Token Generation")
	tokenGen := anonymous.NewTokenGenerator()

	// Generate base randomness for cross-chain consistency
	baseRandom := make([]byte, 32)
	if _, err := rand.Read(baseRandom); err != nil {
		log.Fatalf("❌ Failed to generate base randomness: %v", err)
	}
	fmt.Printf("Generated base randomness: %x...\n", baseRandom[:8])

	fmt.Println("Generating anonymous token...")
	token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		log.Fatalf("❌ Anonymous token generation failed: %v", err)
	}

	fmt.Printf("✅ Anonymous token generated:\n")
	fmt.Printf("   BaseID: %x...\n", token.BaseID[:8])
	fmt.Printf("   AuditToken: %d bytes\n", len(token.AuditToken))

	// Demonstrate deterministic BaseID generation
	fmt.Println("\nDemonstrating deterministic BaseID generation...")
	token2, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		log.Fatalf("❌ Second token generation failed: %v", err)
	}

	if fmt.Sprintf("%x", token.BaseID) == fmt.Sprintf("%x", token2.BaseID) {
		fmt.Println("✅ BaseID is deterministic (same randomness produces same BaseID)")
	} else {
		fmt.Println("❌ BaseID is not deterministic")
	}

	// Step 5: Audit Operations
	fmt.Println("\n🔍 Step 5: Audit Operations")
	auditModule := audit.NewAuditModule("example_audit.log")
	auditModule.SetCertificateManager(certManager)

	// Authorize an auditor
	auditorID := "regulatory_auditor_001"
	fmt.Printf("Authorizing auditor: %s\n", auditorID)
	err = auditModule.AddAuthorizedAuditor(auditorID)
	if err != nil {
		log.Fatalf("❌ Failed to authorize auditor: %v", err)
	}
	fmt.Println("✅ Auditor authorized")

	// Perform audit
	fmt.Println("Performing audit to recover original user identity...")
	recoveredUserID, recoveredBaseID, err := auditModule.PerformAudit(
		auditorID,
		auditorKeys.PrivateKey,
		token.AuditToken,
	)
	if err != nil {
		log.Fatalf("❌ Audit operation failed: %v", err)
	}

	fmt.Printf("✅ Audit completed successfully:\n")
	fmt.Printf("   Recovered User ID: %s\n", recoveredUserID)
	fmt.Printf("   Recovered BaseID: %x...\n", recoveredBaseID[:8])

	// Verify audit results
	if recoveredUserID != userID {
		log.Fatalf("❌ Audit recovered wrong user ID: expected %s, got %s", userID, recoveredUserID)
	}

	if fmt.Sprintf("%x", recoveredBaseID) != fmt.Sprintf("%x", token.BaseID) {
		log.Fatal("❌ Audit recovered wrong BaseID")
	}

	fmt.Println("✅ Audit results verified - original identity recovered correctly")

	// Step 6: Audit Log Review
	fmt.Println("\n📊 Step 6: Audit Log Review")

	logs, err := auditModule.GetAuditLogs("", nil, nil)
	if err != nil {
		log.Fatalf("❌ Failed to get audit logs: %v", err)
	}

	fmt.Printf("Retrieved %d audit log entries:\n", len(logs))
	for i, logEntry := range logs {
		fmt.Printf("   %d. %s - %s (%v)\n",
			i+1,
			logEntry.Activity,
			logEntry.Timestamp.Format("15:04:05"),
			logEntry.Success,
		)
	}

	// Display audit statistics
	stats := auditModule.GetAuditStatistics()
	fmt.Printf("\n📈 Audit Statistics:\n")
	fmt.Printf("   Total logs: %v\n", stats["total_logs"])
	fmt.Printf("   Successful operations: %v\n", stats["successful_operations"])
	fmt.Printf("   Failed operations: %v\n", stats["failed_operations"])
	fmt.Printf("   Authorized auditors: %v\n", stats["authorized_auditors"])

	// Step 7: Cross-Chain Demonstration
	fmt.Println("\n🌐 Step 7: Cross-Chain Demonstration")

	fmt.Println("Simulating deployment on multiple blockchains...")
	chains := []string{"Ethereum", "Polygon", "Arbitrum", "Optimism"}

	for _, chainName := range chains {
		// Generate token for the same user on different chains
		// Using the same baseRandom ensures consistent BaseID across chains
		chainToken, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			log.Fatalf("❌ Token generation failed for %s: %v", chainName, err)
		}

		// Verify BaseID consistency
		if fmt.Sprintf("%x", chainToken.BaseID) != fmt.Sprintf("%x", token.BaseID) {
			log.Fatalf("❌ BaseID inconsistency detected on %s", chainName)
		}

		fmt.Printf("✅ %s: BaseID %x... (consistent)\n", chainName, chainToken.BaseID[:8])
	}

	fmt.Println("\n🎉 zkA3 Basic Usage Example Completed Successfully!")
	fmt.Println("=====================================================")
	fmt.Println("\nKey Features Demonstrated:")
	fmt.Println("• System initialization and key generation")
	fmt.Println("• Certificate issuance and verification")
	fmt.Println("• Anonymous token generation with deterministic BaseID")
	fmt.Println("• Audit operations with privacy preservation")
	fmt.Println("• Cross-chain identity consistency")
	fmt.Println("• Comprehensive audit logging")

	fmt.Println("\nNext Steps:")
	fmt.Println("• Explore the zero-knowledge proof example")
	fmt.Println("• Try the cross-chain scenario example")
	fmt.Println("• Run the performance benchmarks")
}
