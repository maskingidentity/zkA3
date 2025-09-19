package certificate_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"

	"zka3-implementation/internal/certificate"
)

// Example demonstrates basic certificate operations
func Example() {
	// Generate publisher key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	// Convert to byte format required by the certificate manager
	privKeyBytes := make([]byte, 32)
	privateKey.D.FillBytes(privKeyBytes)

	pubKeyBytes := make([]byte, 65)
	pubKeyBytes[0] = 0x04
	privateKey.PublicKey.X.FillBytes(pubKeyBytes[1:33])
	privateKey.PublicKey.Y.FillBytes(pubKeyBytes[33:65])

	// Create certificate manager
	manager := certificate.NewCertificateManager()

	// Issue a certificate for a user
	userID := "alice@example.com"
	cert, err := manager.IssueCertificate(privKeyBytes, userID)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Certificate issued for user: %s\n", cert.UserID)
	fmt.Printf("Certificate signature length: %d bytes\n", len(cert.Signature))
	fmt.Printf("Certificate nonce length: %d bytes\n", len(cert.Nonce))

	// Verify the certificate
	isValid := manager.VerifyCertificate(pubKeyBytes, userID, cert)
	if isValid {
		fmt.Println("Certificate verification: PASSED")
	} else {
		fmt.Println("Certificate verification: FAILED")
	}

	// Retrieve the certificate from storage
	retrievedCert, err := manager.GetCertificate(userID)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Retrieved certificate for user: %s\n", retrievedCert.UserID)

	// List all certificates
	allCerts, err := manager.ListCertificates()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Total certificates in store: %d\n", len(allCerts))

	// Output:
	// Certificate issued for user: alice@example.com
	// Certificate signature length: 64 bytes
	// Certificate nonce length: 32 bytes
	// Certificate verification: PASSED
	// Retrieved certificate for user: alice@example.com
	// Total certificates in store: 1
}

// ExampleCertificateStore demonstrates certificate storage operations
func ExampleCertificateStore() {
	// Create a new certificate store
	store := certificate.NewCertificateStore()

	// This example shows how to use the store directly
	// In practice, you would use CertificateManager which includes the store
	_ = store // Use the store variable to avoid unused variable error

	fmt.Println("Certificate store created successfully")
	fmt.Println("Store is ready for certificate operations")

	// Output:
	// Certificate store created successfully
	// Store is ready for certificate operations
}

// ExampleCertificateManager_IssueCertificate demonstrates certificate issuance
func ExampleCertificateManager_IssueCertificate() {
	// Generate a test key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privKeyBytes := make([]byte, 32)
	privateKey.D.FillBytes(privKeyBytes)

	// Create certificate manager
	manager := certificate.NewCertificateManager()

	// Issue certificates for multiple users
	users := []string{"user1@example.com", "user2@example.com", "user3@example.com"}

	for _, userID := range users {
		cert, err := manager.IssueCertificate(privKeyBytes, userID)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Certificate issued for: %s\n", cert.UserID)
	}

	// List all issued certificates
	allCerts, err := manager.ListCertificates()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Total certificates issued: %d\n", len(allCerts))

	// Output:
	// Certificate issued for: user1@example.com
	// Certificate issued for: user2@example.com
	// Certificate issued for: user3@example.com
	// Total certificates issued: 3
}

// ExampleCertificateManager_VerifyCertificate demonstrates certificate verification
func ExampleCertificateManager_VerifyCertificate() {
	// Generate publisher key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privKeyBytes := make([]byte, 32)
	privateKey.D.FillBytes(privKeyBytes)

	pubKeyBytes := make([]byte, 65)
	pubKeyBytes[0] = 0x04
	privateKey.PublicKey.X.FillBytes(pubKeyBytes[1:33])
	privateKey.PublicKey.Y.FillBytes(pubKeyBytes[33:65])

	// Create certificate manager
	manager := certificate.NewCertificateManager()

	// Issue a certificate
	userID := "test@example.com"
	cert, err := manager.IssueCertificate(privKeyBytes, userID)
	if err != nil {
		log.Fatal(err)
	}

	// Verify with correct parameters
	isValid := manager.VerifyCertificate(pubKeyBytes, userID, cert)
	fmt.Printf("Verification with correct key and user: %t\n", isValid)

	// Verify with wrong user ID
	isValid = manager.VerifyCertificate(pubKeyBytes, "wrong@example.com", cert)
	fmt.Printf("Verification with wrong user ID: %t\n", isValid)

	// Generate wrong key pair for testing
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	wrongPubKeyBytes := make([]byte, 65)
	wrongPubKeyBytes[0] = 0x04
	wrongKey.PublicKey.X.FillBytes(wrongPubKeyBytes[1:33])
	wrongKey.PublicKey.Y.FillBytes(wrongPubKeyBytes[33:65])

	// Verify with wrong public key
	isValid = manager.VerifyCertificate(wrongPubKeyBytes, userID, cert)
	fmt.Printf("Verification with wrong public key: %t\n", isValid)

	// Output:
	// Verification with correct key and user: true
	// Verification with wrong user ID: false
	// Verification with wrong public key: false
}
