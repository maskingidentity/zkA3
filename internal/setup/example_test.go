package setup

import (
	"fmt"
	"log"
)

// Example_completeWorkflow demonstrates the complete setup workflow
func Example_completeWorkflow() {
	// Create a new setup module
	setupModule := NewSetupModule()

	// Step 1: Initialize the system with 128-bit security
	fmt.Println("Step 1: Initializing zkA3 system...")
	params, err := setupModule.Setup(128)
	if err != nil {
		log.Fatalf("System setup failed: %v", err)
	}
	fmt.Printf("✓ System initialized with %d-bit security\n", params.PublicParams.SecurityLevel)
	fmt.Printf("✓ CRS generated (%d bytes)\n", len(params.CRS))
	fmt.Printf("✓ Using curve: %s\n", params.PublicParams.CurveType)

	// Step 2: Generate auditor keys
	fmt.Println("\nStep 2: Generating auditor keys...")
	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		log.Fatalf("Auditor key generation failed: %v", err)
	}
	fmt.Printf("✓ Auditor keys generated\n")
	fmt.Printf("  - Private key: %d bytes\n", len(auditorKeys.PrivateKey))
	fmt.Printf("  - Public key: %d bytes\n", len(auditorKeys.PublicKey))

	// Step 3: Generate publisher keys
	fmt.Println("\nStep 3: Generating publisher keys...")
	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		log.Fatalf("Publisher key generation failed: %v", err)
	}
	fmt.Printf("✓ Publisher keys generated\n")
	fmt.Printf("  - Private key: %d bytes\n", len(publisherKeys.PrivateKey))
	fmt.Printf("  - Public key: %d bytes\n", len(publisherKeys.PublicKey))

	// Step 4: Validate all generated keys
	fmt.Println("\nStep 4: Validating generated keys...")

	if err := setupModule.ValidateKeys(auditorKeys); err != nil {
		log.Fatalf("Auditor key validation failed: %v", err)
	}
	fmt.Println("✓ Auditor keys validated successfully")

	if err := setupModule.ValidateKeys(publisherKeys); err != nil {
		log.Fatalf("Publisher key validation failed: %v", err)
	}
	fmt.Println("✓ Publisher keys validated successfully")

	fmt.Println("\n🎉 zkA3 system setup completed successfully!")
	fmt.Println("The system is now ready for certificate issuance and anonymous token generation.")

	// Output:
	// Step 1: Initializing zkA3 system...
	// ✓ System initialized with 128-bit security
	// ✓ CRS generated (64 bytes)
	// ✓ Using curve: BN254
	//
	// Step 2: Generating auditor keys...
	// ✓ Auditor keys generated
	//   - Private key: 32 bytes
	//   - Public key: 64 bytes
	//
	// Step 3: Generating publisher keys...
	// ✓ Publisher keys generated
	//   - Private key: 32 bytes
	//   - Public key: 64 bytes
	//
	// Step 4: Validating generated keys...
	// ✓ Auditor keys validated successfully
	// ✓ Publisher keys validated successfully
	//
	// 🎉 zkA3 system setup completed successfully!
	// The system is now ready for certificate issuance and anonymous token generation.
}

// Example_setup demonstrates basic system setup
func Example_setup() {
	setupModule := NewSetupModule()

	// Setup with different security levels
	params128, _ := setupModule.Setup(128)
	params256, _ := setupModule.Setup(256)

	fmt.Printf("128-bit security: CRS size = %d bytes\n", len(params128.CRS))
	fmt.Printf("256-bit security: CRS size = %d bytes\n", len(params256.CRS))

	// Output:
	// 128-bit security: CRS size = 64 bytes
	// 256-bit security: CRS size = 128 bytes
}

// Example_generateAuditorKeys demonstrates auditor key generation
func Example_generateAuditorKeys() {
	setupModule := NewSetupModule()
	params, _ := setupModule.Setup(128)

	// Generate multiple auditor key pairs
	keys1, _ := setupModule.GenerateAuditorKeys(params)
	keys2, _ := setupModule.GenerateAuditorKeys(params)

	// Keys should be different
	fmt.Printf("Keys are different: %t\n", string(keys1.PrivateKey) != string(keys2.PrivateKey))
	fmt.Printf("Key sizes are consistent: %t\n",
		len(keys1.PrivateKey) == len(keys2.PrivateKey) &&
			len(keys1.PublicKey) == len(keys2.PublicKey))

	// Output:
	// Keys are different: true
	// Key sizes are consistent: true
}

// Example_validateKeys demonstrates key validation
func Example_validateKeys() {
	setupModule := NewSetupModule()
	params, _ := setupModule.Setup(128)

	// Generate valid keys
	validKeys, _ := setupModule.GenerateAuditorKeys(params)

	// Validate the keys
	err := setupModule.ValidateKeys(validKeys)
	fmt.Printf("Valid keys pass validation: %t\n", err == nil)

	// Output:
	// Valid keys pass validation: true
}
