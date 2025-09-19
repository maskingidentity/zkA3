package test

import (
	"crypto/rand"
	"fmt"
	"testing"

	"zka3-implementation/internal/anonymous"
	"zka3-implementation/internal/certificate"
	"zka3-implementation/internal/setup"
	"zka3-implementation/internal/types"
)

// ChainSimulator simulates a blockchain environment for cross-chain testing
type ChainSimulator struct {
	ChainID      string
	Tokens       map[string]*types.AnonymousToken // BaseID -> Token mapping
	Transactions []Transaction
}

// Transaction represents a cross-chain transaction
type Transaction struct {
	ChainID   string
	BaseID    string
	Timestamp int64
	Valid     bool
}

// NewChainSimulator creates a new blockchain simulator
func NewChainSimulator(chainID string) *ChainSimulator {
	return &ChainSimulator{
		ChainID:      chainID,
		Tokens:       make(map[string]*types.AnonymousToken),
		Transactions: make([]Transaction, 0),
	}
}

// RegisterToken registers an anonymous token on the simulated chain
func (cs *ChainSimulator) RegisterToken(baseID string, token *types.AnonymousToken) error {
	if _, exists := cs.Tokens[baseID]; exists {
		return fmt.Errorf("token with BaseID %s already exists on chain %s", baseID, cs.ChainID)
	}

	cs.Tokens[baseID] = token

	// Record transaction
	tx := Transaction{
		ChainID:   cs.ChainID,
		BaseID:    baseID,
		Timestamp: 0, // Simplified timestamp
		Valid:     true,
	}
	cs.Transactions = append(cs.Transactions, tx)

	return nil
}

// VerifyToken verifies if a token exists and is valid on the chain
func (cs *ChainSimulator) VerifyToken(baseID string) bool {
	_, exists := cs.Tokens[baseID]
	return exists
}

// GetTokenCount returns the number of tokens registered on the chain
func (cs *ChainSimulator) GetTokenCount() int {
	return len(cs.Tokens)
}

// TestCrossChainIdentityConsistency tests that the same user generates the same BaseID across chains
// Implements requirement 6.5: Cross-chain scenario testing
func TestCrossChainIdentityConsistency(t *testing.T) {
	t.Log("Starting cross-chain identity consistency test...")

	// Setup system
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Auditor key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Publisher key generation failed: %v", err)
	}

	// Issue certificate for a user
	certManager := certificate.NewCertificateManager()
	userID := "crosschain_user_001"
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
	if err != nil {
		t.Fatalf("Certificate issuance failed: %v", err)
	}

	// Generate the same baseRandom for consistency testing
	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	// Create multiple chain simulators
	chains := []*ChainSimulator{
		NewChainSimulator("ethereum"),
		NewChainSimulator("polygon"),
		NewChainSimulator("arbitrum"),
		NewChainSimulator("optimism"),
	}

	tokenGen := anonymous.NewTokenGenerator()
	var baseIDs []string

	// Generate tokens for the same user on different chains
	for _, chain := range chains {
		t.Logf("Generating token for chain: %s", chain.ChainID)

		// Generate anonymous token (should produce same BaseID)
		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			t.Fatalf("Token generation failed for chain %s: %v", chain.ChainID, err)
		}

		baseIDStr := fmt.Sprintf("%x", token.BaseID)
		baseIDs = append(baseIDs, baseIDStr)

		// Register token on the simulated chain
		err = chain.RegisterToken(baseIDStr, token)
		if err != nil {
			t.Fatalf("Token registration failed for chain %s: %v", chain.ChainID, err)
		}

		t.Logf("✓ Token registered on %s with BaseID: %s...", chain.ChainID, baseIDStr[:16])
	}

	// Verify all BaseIDs are identical (deterministic cross-chain identity)
	firstBaseID := baseIDs[0]
	for i, baseID := range baseIDs {
		if baseID != firstBaseID {
			t.Fatalf("BaseID mismatch: chain %d has different BaseID", i)
		}
	}

	t.Logf("✅ Cross-chain identity consistency verified across %d chains!", len(chains))

	// Verify tokens can be found on all chains
	for _, chain := range chains {
		if !chain.VerifyToken(firstBaseID) {
			t.Fatalf("Token not found on chain %s", chain.ChainID)
		}
	}

	t.Log("✅ Cross-chain token verification completed successfully!")
}

// TestCrossChainTokenUniqueness tests that different users have different BaseIDs
func TestCrossChainTokenUniqueness(t *testing.T) {
	t.Log("Starting cross-chain token uniqueness test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()
	chain := NewChainSimulator("test_chain")

	// Create multiple users
	users := []string{"alice", "bob", "charlie", "diana"}
	baseIDs := make(map[string]string) // userID -> baseID

	for _, userID := range users {
		// Issue certificate
		cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
		if err != nil {
			t.Fatalf("Certificate issuance failed for %s: %v", userID, err)
		}

		// Generate unique baseRandom for each user
		baseRandom := make([]byte, 32)
		rand.Read(baseRandom)

		// Generate token
		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
		if err != nil {
			t.Fatalf("Token generation failed for %s: %v", userID, err)
		}

		baseIDStr := fmt.Sprintf("%x", token.BaseID)
		baseIDs[userID] = baseIDStr

		// Register on chain
		err = chain.RegisterToken(baseIDStr, token)
		if err != nil {
			t.Fatalf("Token registration failed for %s: %v", userID, err)
		}

		t.Logf("✓ User %s registered with BaseID: %s...", userID, baseIDStr[:16])
	}

	// Verify all BaseIDs are unique
	seenBaseIDs := make(map[string]string)
	for userID, baseID := range baseIDs {
		if existingUser, exists := seenBaseIDs[baseID]; exists {
			t.Fatalf("BaseID collision detected: users %s and %s have the same BaseID", userID, existingUser)
		}
		seenBaseIDs[baseID] = userID
	}

	t.Logf("✅ Token uniqueness verified for %d users!", len(users))
}

// TestCrossChainScenarioWithRandomness tests different randomness scenarios
func TestCrossChainScenarioWithRandomness(t *testing.T) {
	t.Log("Starting cross-chain randomness scenario test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	userID := "randomness_test_user"
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
	if err != nil {
		t.Fatalf("Certificate issuance failed: %v", err)
	}

	// Test 1: Same randomness produces same BaseID
	t.Log("Test 1: Deterministic BaseID generation...")
	baseRandom1 := []byte("fixed_randomness_for_testing_32b")

	token1, err := tokenGen.GenerateAnonymousToken(cert, baseRandom1, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Token generation 1 failed: %v", err)
	}

	token2, err := tokenGen.GenerateAnonymousToken(cert, baseRandom1, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Token generation 2 failed: %v", err)
	}

	if fmt.Sprintf("%x", token1.BaseID) != fmt.Sprintf("%x", token2.BaseID) {
		t.Fatal("Same randomness should produce same BaseID")
	}
	t.Log("✓ Deterministic BaseID generation verified")

	// Test 2: Different randomness produces different BaseID
	t.Log("Test 2: Different randomness produces different BaseID...")
	baseRandom2 := []byte("different_randomness_for_test_32")

	token3, err := tokenGen.GenerateAnonymousToken(cert, baseRandom2, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Token generation 3 failed: %v", err)
	}

	if fmt.Sprintf("%x", token1.BaseID) == fmt.Sprintf("%x", token3.BaseID) {
		t.Fatal("Different randomness should produce different BaseID")
	}
	t.Log("✓ Different randomness produces different BaseID verified")

	// Test 3: Cross-chain deployment simulation
	t.Log("Test 3: Cross-chain deployment simulation...")
	chains := []string{"mainnet", "testnet", "sidechain"}

	for _, chainName := range chains {
		// Use the same randomness for cross-chain consistency
		token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom1, auditorKeys.PublicKey)
		if err != nil {
			t.Fatalf("Token generation failed for %s: %v", chainName, err)
		}

		// Verify BaseID is consistent across chains
		if fmt.Sprintf("%x", token.BaseID) != fmt.Sprintf("%x", token1.BaseID) {
			t.Fatalf("BaseID inconsistency detected on chain %s", chainName)
		}

		t.Logf("✓ Consistent BaseID verified on %s", chainName)
	}

	t.Log("✅ Cross-chain randomness scenario test completed successfully!")
}

// TestCrossChainAuditScenario tests auditing across multiple chains
func TestCrossChainAuditScenario(t *testing.T) {
	t.Log("Starting cross-chain audit scenario test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	// Create chains
	ethereumChain := NewChainSimulator("ethereum")
	polygonChain := NewChainSimulator("polygon")

	// Create user and certificate
	userID := "crosschain_audit_user"
	cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
	if err != nil {
		t.Fatalf("Certificate issuance failed: %v", err)
	}

	// Generate consistent BaseID for cross-chain use
	baseRandom := make([]byte, 32)
	rand.Read(baseRandom)

	// Deploy on Ethereum
	ethToken, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Ethereum token generation failed: %v", err)
	}

	ethBaseID := fmt.Sprintf("%x", ethToken.BaseID)
	err = ethereumChain.RegisterToken(ethBaseID, ethToken)
	if err != nil {
		t.Fatalf("Ethereum token registration failed: %v", err)
	}

	// Deploy on Polygon (same BaseID expected)
	polyToken, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
	if err != nil {
		t.Fatalf("Polygon token generation failed: %v", err)
	}

	polyBaseID := fmt.Sprintf("%x", polyToken.BaseID)
	err = polygonChain.RegisterToken(polyBaseID, polyToken)
	if err != nil {
		t.Fatalf("Polygon token registration failed: %v", err)
	}

	// Verify BaseIDs are identical
	if ethBaseID != polyBaseID {
		t.Fatal("Cross-chain BaseID mismatch")
	}

	t.Logf("✓ Cross-chain deployment successful with BaseID: %s...", ethBaseID[:16])

	// Simulate audit scenario: auditor can decrypt tokens from both chains
	// and should recover the same user identity

	// Audit Ethereum token
	ethDecrypted, ethRecoveredBaseID, err := tokenGen.DecryptAuditToken(auditorKeys.PrivateKey, ethToken.AuditToken)
	if err != nil {
		t.Fatalf("Ethereum audit token decryption failed: %v", err)
	}

	// Audit Polygon token
	polyDecrypted, polyRecoveredBaseID, err := tokenGen.DecryptAuditToken(auditorKeys.PrivateKey, polyToken.AuditToken)
	if err != nil {
		t.Fatalf("Polygon audit token decryption failed: %v", err)
	}

	// Verify recovered data is consistent
	if ethDecrypted.UserID != polyDecrypted.UserID {
		t.Fatal("Cross-chain audit recovered different user IDs")
	}

	if ethDecrypted.UserID != userID {
		t.Fatalf("Audit recovered wrong user ID: expected %s, got %s", userID, ethDecrypted.UserID)
	}

	if fmt.Sprintf("%x", ethRecoveredBaseID) != fmt.Sprintf("%x", polyRecoveredBaseID) {
		t.Fatal("Cross-chain audit recovered different BaseIDs")
	}

	t.Logf("✓ Cross-chain audit successful: recovered user %s", ethDecrypted.UserID)
	t.Log("✅ Cross-chain audit scenario test completed successfully!")
}

// TestCrossChainScalability tests system performance with multiple chains and users
func TestCrossChainScalability(t *testing.T) {
	t.Log("Starting cross-chain scalability test...")

	// Setup
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("System setup failed: %v", err)
	}

	auditorKeys, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	publisherKeys, err := setupModule.GeneratePublisherKeys(params)
	if err != nil {
		t.Fatalf("Key generation failed: %v", err)
	}

	certManager := certificate.NewCertificateManager()
	tokenGen := anonymous.NewTokenGenerator()

	// Create multiple chains
	numChains := 5
	numUsersPerChain := 10
	chains := make([]*ChainSimulator, numChains)

	for i := 0; i < numChains; i++ {
		chains[i] = NewChainSimulator(fmt.Sprintf("chain_%d", i))
	}

	totalTokens := 0

	// Deploy tokens across multiple chains
	for chainIdx, chain := range chains {
		t.Logf("Processing chain %d (%s)...", chainIdx, chain.ChainID)

		for userIdx := 0; userIdx < numUsersPerChain; userIdx++ {
			userID := fmt.Sprintf("user_%d_%d", chainIdx, userIdx)

			// Issue certificate
			cert, err := certManager.IssueCertificate(publisherKeys.PrivateKey, userID)
			if err != nil {
				t.Fatalf("Certificate issuance failed for %s: %v", userID, err)
			}

			// Generate token
			baseRandom := make([]byte, 32)
			rand.Read(baseRandom)

			token, err := tokenGen.GenerateAnonymousToken(cert, baseRandom, auditorKeys.PublicKey)
			if err != nil {
				t.Fatalf("Token generation failed for %s: %v", userID, err)
			}

			// Register on chain
			baseIDStr := fmt.Sprintf("%x", token.BaseID)
			err = chain.RegisterToken(baseIDStr, token)
			if err != nil {
				t.Fatalf("Token registration failed for %s: %v", userID, err)
			}

			totalTokens++
		}

		t.Logf("✓ Chain %s: %d tokens registered", chain.ChainID, chain.GetTokenCount())
	}

	// Verify total deployment
	totalRegistered := 0
	for _, chain := range chains {
		totalRegistered += chain.GetTokenCount()
	}

	if totalRegistered != totalTokens {
		t.Fatalf("Token count mismatch: expected %d, got %d", totalTokens, totalRegistered)
	}

	t.Logf("✅ Scalability test completed: %d tokens across %d chains!", totalTokens, numChains)
}
