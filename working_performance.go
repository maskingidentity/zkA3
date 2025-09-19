package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"zka3-implementation/internal/crypto"
	"zka3-implementation/internal/zkproof"
)

func main() {
	fmt.Println("=== zkA3 Working Performance Test ===")
	fmt.Println("ECDSA + ElGamal + ZK Circuit Analysis")
	fmt.Println()

	// 1. MiMC Hash Performance
	fmt.Println("1. MiMC Hash Performance...")
	testMiMCPerformance()

	// 2. ElGamal Encryption Performance
	fmt.Println("\n2. ElGamal Encryption Performance...")
	testElGamalPerformance()

	// 3. ECDSA Key Generation Performance
	fmt.Println("\n3. ECDSA Key Generation Performance...")
	testECDSAPerformance()

	// 4. ZK Circuit Analysis
	fmt.Println("\n4. ZK Circuit Complexity Analysis...")
	testCircuitAnalysis()

	fmt.Println("\n=== Performance Test Complete ===")
}

func testMiMCPerformance() {
	mimc := crypto.NewCircuitCompatibleMiMC()
	iterations := 1000

	// Single input hash
	data := crypto.GenerateRandomBytes(32)
	start := time.Now()
	for i := 0; i < iterations; i++ {
		_ = mimc.HashSingle(data)
	}
	singleTime := time.Since(start) / time.Duration(iterations)

	// Two input hash
	data1 := crypto.GenerateRandomBytes(32)
	data2 := crypto.GenerateRandomBytes(32)
	start = time.Now()
	for i := 0; i < iterations; i++ {
		_ = mimc.HashTwo(data1, data2)
	}
	twoTime := time.Since(start) / time.Duration(iterations)

	// Multiple input hash
	data3 := crypto.GenerateRandomBytes(32)
	start = time.Now()
	for i := 0; i < iterations; i++ {
		_ = mimc.HashMultiple(data1, data2, data3)
	}
	multiTime := time.Since(start) / time.Duration(iterations)

	fmt.Printf("   Single input (32 bytes): %v\n", singleTime)
	fmt.Printf("   Two inputs (32 bytes each): %v\n", twoTime)
	fmt.Printf("   Multiple inputs (32 bytes x3): %v\n", multiTime)
}

func testElGamalPerformance() {
	// Key generation
	start := time.Now()
	keyPair, err := crypto.GenerateElGamalKeyPair()
	keyGenTime := time.Since(start)

	if err != nil {
		log.Printf("ElGamal key generation failed: %v", err)
		return
	}

	fmt.Printf("   Key generation: %v\n", keyGenTime)

	publicKey := keyPair.SerializePublicKey()
	privateKey := keyPair.SerializePrivateKey()

	// Encryption/Decryption performance
	message := []byte("Test message for ElGamal performance measurement")
	iterations := 50
	var totalEncTime, totalDecTime time.Duration
	successCount := 0

	for i := 0; i < iterations; i++ {
		// Encryption
		encStart := time.Now()
		ciphertext, err := crypto.ElGamalEncrypt(publicKey, message)
		encTime := time.Since(encStart)

		if err != nil {
			continue
		}

		// Decryption
		decStart := time.Now()
		decrypted, err := crypto.ElGamalDecrypt(privateKey, ciphertext)
		decTime := time.Since(decStart)

		if err != nil || string(decrypted) != string(message) {
			continue
		}

		totalEncTime += encTime
		totalDecTime += decTime
		successCount++

		if i == 0 {
			fmt.Printf("   Ciphertext size: %d bytes (original: %d bytes)\n",
				len(ciphertext), len(message))
		}
	}

	if successCount > 0 {
		avgEncTime := totalEncTime / time.Duration(successCount)
		avgDecTime := totalDecTime / time.Duration(successCount)
		fmt.Printf("   Average encryption: %v (%d runs)\n", avgEncTime, successCount)
		fmt.Printf("   Average decryption: %v (%d runs)\n", avgDecTime, successCount)
	}
}

func testECDSAPerformance() {
	iterations := 50
	var totalTime time.Duration
	successCount := 0

	for i := 0; i < iterations; i++ {
		start := time.Now()
		_, publicKey, err := generateECDSAKeyPair()
		elapsed := time.Since(start)

		if err != nil {
			continue
		}

		totalTime += elapsed
		successCount++

		if i == 0 {
			fmt.Printf("   Public key size: %d bytes (uncompressed)\n", len(publicKey))
		}
	}

	if successCount > 0 {
		avgTime := totalTime / time.Duration(successCount)
		fmt.Printf("   Average key generation: %v (%d runs)\n", avgTime, successCount)
	}
}

func testCircuitAnalysis() {
	ps := zkproof.NewProofSystem()

	start := time.Now()
	err := ps.Setup()
	setupTime := time.Since(start)

	if err != nil {
		log.Printf("Circuit setup failed: %v", err)
		return
	}

	fmt.Printf("   Circuit setup time: %v\n", setupTime)

	info, err := ps.GetCircuitInfo()
	if err != nil {
		log.Printf("Failed to get circuit info: %v", err)
		return
	}

	fmt.Printf("   Circuit Statistics:\n")
	for key, value := range info {
		fmt.Printf("     %s: %v\n", key, value)
	}

	// Analysis
	if constraints, ok := info["constraints"].(int); ok {
		fmt.Printf("   Analysis:\n")
		if constraints > 9000 {
			fmt.Printf("     Complexity: HIGH - Complete ECDSA + ElGamal verification\n")
		} else if constraints > 5000 {
			fmt.Printf("     Complexity: MEDIUM - Partial cryptographic verification\n")
		} else {
			fmt.Printf("     Complexity: LOW - Basic verification only\n")
		}

		estimatedTime := float64(constraints) * 0.003
		fmt.Printf("     Estimated proof time: %.1fms\n", estimatedTime)
	}
}

func generateECDSAKeyPair() (*ecdsa.PrivateKey, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	publicKeyBytes := make([]byte, 65)
	publicKeyBytes[0] = 0x04
	privateKey.PublicKey.X.FillBytes(publicKeyBytes[1:33])
	privateKey.PublicKey.Y.FillBytes(publicKeyBytes[33:65])

	return privateKey, publicKeyBytes, nil
}
