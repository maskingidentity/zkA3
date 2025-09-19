package setup

import (
	"testing"
	"zka3-implementation/internal/types"
)

func TestSetupModule_Setup(t *testing.T) {
	setupModule := NewSetupModule()

	tests := []struct {
		name          string
		securityParam int
		expectError   bool
		errorCode     int
	}{
		{
			name:          "Valid 128-bit security parameter",
			securityParam: 128,
			expectError:   false,
		},
		{
			name:          "Valid 256-bit security parameter",
			securityParam: 256,
			expectError:   false,
		},
		{
			name:          "Valid 80-bit security parameter (minimum)",
			securityParam: 80,
			expectError:   false,
		},
		{
			name:          "Invalid security parameter - too low",
			securityParam: 64,
			expectError:   true,
			errorCode:     types.ErrInvalidSecParam,
		},
		{
			name:          "Invalid security parameter - too high",
			securityParam: 512,
			expectError:   true,
			errorCode:     types.ErrInvalidSecParam,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params, err := setupModule.Setup(tt.securityParam)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
					return
				}

				if zkErr, ok := err.(*types.ZKA3Error); ok {
					if zkErr.Code != tt.errorCode {
						t.Errorf("Expected error code %d, got %d", tt.errorCode, zkErr.Code)
					}
				} else {
					t.Errorf("Expected ZKA3Error, got %T", err)
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
				return
			}

			if params == nil {
				t.Error("Expected non-nil system parameters")
				return
			}

			// Validate CRS
			expectedCRSSize := tt.securityParam / 8 * 4
			if len(params.CRS) != expectedCRSSize {
				t.Errorf("Expected CRS size %d, got %d", expectedCRSSize, len(params.CRS))
			}

			// Validate public parameters
			if params.PublicParams == nil {
				t.Error("Expected non-nil public parameters")
				return
			}

			if params.PublicParams.SecurityLevel != tt.securityParam {
				t.Errorf("Expected security level %d, got %d", tt.securityParam, params.PublicParams.SecurityLevel)
			}

			if params.PublicParams.CurveType != "BN254" {
				t.Errorf("Expected curve type BN254, got %s", params.PublicParams.CurveType)
			}

			// Validate that CRS is not all zeros
			allZeros := true
			for _, b := range params.CRS {
				if b != 0 {
					allZeros = false
					break
				}
			}
			if allZeros {
				t.Error("CRS should not be all zeros")
			}
		})
	}
}

func TestSetupModule_GenerateAuditorKeys(t *testing.T) {
	setupModule := NewSetupModule()

	// First generate valid system parameters
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Failed to setup system: %v", err)
	}

	tests := []struct {
		name        string
		params      *types.SystemParams
		expectError bool
		errorCode   int
	}{
		{
			name:        "Valid system parameters",
			params:      params,
			expectError: false,
		},
		{
			name:        "Nil system parameters",
			params:      nil,
			expectError: true,
			errorCode:   types.ErrInvalidParams,
		},
		{
			name: "Invalid system parameters - nil public params",
			params: &types.SystemParams{
				CRS:          params.CRS,
				PublicParams: nil,
			},
			expectError: true,
			errorCode:   types.ErrInvalidParams,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyPair, err := setupModule.GenerateAuditorKeys(tt.params)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
					return
				}

				if zkErr, ok := err.(*types.ZKA3Error); ok {
					if zkErr.Code != tt.errorCode {
						t.Errorf("Expected error code %d, got %d", tt.errorCode, zkErr.Code)
					}
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
				return
			}

			if keyPair == nil {
				t.Error("Expected non-nil key pair")
				return
			}

			// Validate key sizes
			if len(keyPair.PrivateKey) != types.PrivateKeySize {
				t.Errorf("Expected private key size %d, got %d", types.PrivateKeySize, len(keyPair.PrivateKey))
			}

			if len(keyPair.PublicKey) != types.PublicKeySize {
				t.Errorf("Expected public key size %d, got %d", types.PublicKeySize, len(keyPair.PublicKey))
			}

			// Validate keys are not all zeros
			if setupModule.isZeroKey(keyPair.PrivateKey) {
				t.Error("Private key should not be all zeros")
			}

			if setupModule.isZeroKey(keyPair.PublicKey) {
				t.Error("Public key should not be all zeros")
			}

			// Validate key pair using the validation function
			if err := setupModule.ValidateKeys(keyPair); err != nil {
				t.Errorf("Generated key pair failed validation: %v", err)
			}
		})
	}
}

func TestSetupModule_GeneratePublisherKeys(t *testing.T) {
	setupModule := NewSetupModule()

	// First generate valid system parameters
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Failed to setup system: %v", err)
	}

	tests := []struct {
		name        string
		params      *types.SystemParams
		expectError bool
		errorCode   int
	}{
		{
			name:        "Valid system parameters",
			params:      params,
			expectError: false,
		},
		{
			name:        "Nil system parameters",
			params:      nil,
			expectError: true,
			errorCode:   types.ErrInvalidParams,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyPair, err := setupModule.GeneratePublisherKeys(tt.params)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
					return
				}

				if zkErr, ok := err.(*types.ZKA3Error); ok {
					if zkErr.Code != tt.errorCode {
						t.Errorf("Expected error code %d, got %d", tt.errorCode, zkErr.Code)
					}
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
				return
			}

			if keyPair == nil {
				t.Error("Expected non-nil key pair")
				return
			}

			// Validate key sizes
			if len(keyPair.PrivateKey) != types.PrivateKeySize {
				t.Errorf("Expected private key size %d, got %d", types.PrivateKeySize, len(keyPair.PrivateKey))
			}

			if len(keyPair.PublicKey) != types.PublicKeySize {
				t.Errorf("Expected public key size %d, got %d", types.PublicKeySize, len(keyPair.PublicKey))
			}

			// Validate keys are not all zeros
			if setupModule.isZeroKey(keyPair.PrivateKey) {
				t.Error("Private key should not be all zeros")
			}

			if setupModule.isZeroKey(keyPair.PublicKey) {
				t.Error("Public key should not be all zeros")
			}

			// Validate key pair using the validation function
			if err := setupModule.ValidateKeys(keyPair); err != nil {
				t.Errorf("Generated key pair failed validation: %v", err)
			}
		})
	}
}

func TestSetupModule_ValidateKeys(t *testing.T) {
	setupModule := NewSetupModule()

	// Generate valid key pair for testing
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Failed to setup system: %v", err)
	}

	validKeyPair, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Failed to generate valid key pair: %v", err)
	}

	tests := []struct {
		name        string
		keyPair     *types.KeyPair
		expectError bool
		errorCode   int
	}{
		{
			name:        "Valid key pair",
			keyPair:     validKeyPair,
			expectError: false,
		},
		{
			name:        "Nil key pair",
			keyPair:     nil,
			expectError: true,
			errorCode:   types.ErrInvalidKey,
		},
		{
			name: "Zero private key",
			keyPair: &types.KeyPair{
				PrivateKey: make([]byte, types.PrivateKeySize),
				PublicKey:  validKeyPair.PublicKey,
			},
			expectError: true,
			errorCode:   types.ErrInvalidKey,
		},
		{
			name: "Zero public key",
			keyPair: &types.KeyPair{
				PrivateKey: validKeyPair.PrivateKey,
				PublicKey:  make([]byte, types.PublicKeySize),
			},
			expectError: true,
			errorCode:   types.ErrInvalidKey,
		},
		{
			name: "Invalid private key size",
			keyPair: &types.KeyPair{
				PrivateKey: make([]byte, 16), // Wrong size
				PublicKey:  validKeyPair.PublicKey,
			},
			expectError: true,
			errorCode:   types.ErrInvalidKey,
		},
		{
			name: "Invalid public key size",
			keyPair: &types.KeyPair{
				PrivateKey: validKeyPair.PrivateKey,
				PublicKey:  make([]byte, 32), // Wrong size
			},
			expectError: true,
			errorCode:   types.ErrInvalidKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := setupModule.ValidateKeys(tt.keyPair)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
					return
				}

				if zkErr, ok := err.(*types.ZKA3Error); ok {
					if zkErr.Code != tt.errorCode {
						t.Errorf("Expected error code %d, got %d", tt.errorCode, zkErr.Code)
					}
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestSetupModule_KeyGeneration_Determinism(t *testing.T) {
	setupModule := NewSetupModule()

	// Generate system parameters
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Failed to setup system: %v", err)
	}

	// Generate multiple key pairs and ensure they are different
	keyPair1, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Failed to generate first key pair: %v", err)
	}

	keyPair2, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		t.Fatalf("Failed to generate second key pair: %v", err)
	}

	// Keys should be different (randomness test)
	if string(keyPair1.PrivateKey) == string(keyPair2.PrivateKey) {
		t.Error("Generated private keys should be different")
	}

	if string(keyPair1.PublicKey) == string(keyPair2.PublicKey) {
		t.Error("Generated public keys should be different")
	}
}

func TestSetupModule_InterfaceCompliance(t *testing.T) {
	// Test that SetupModule implements SetupInterface
	var _ types.SetupInterface = &SetupModule{}

	setupModule := NewSetupModule()
	if setupModule == nil {
		t.Error("NewSetupModule should return non-nil instance")
	}
}

func TestSetupModule_ConcurrentKeyGeneration(t *testing.T) {
	setupModule := NewSetupModule()

	// Generate system parameters
	params, err := setupModule.Setup(128)
	if err != nil {
		t.Fatalf("Failed to setup system: %v", err)
	}

	// Test concurrent key generation
	const numGoroutines = 10
	results := make(chan *types.KeyPair, numGoroutines)
	errors := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			keyPair, err := setupModule.GenerateAuditorKeys(params)
			if err != nil {
				errors <- err
				return
			}
			results <- keyPair
		}()
	}

	// Collect results
	var keyPairs []*types.KeyPair
	for i := 0; i < numGoroutines; i++ {
		select {
		case keyPair := <-results:
			keyPairs = append(keyPairs, keyPair)
		case err := <-errors:
			t.Errorf("Concurrent key generation failed: %v", err)
		}
	}

	if len(keyPairs) != numGoroutines {
		t.Errorf("Expected %d key pairs, got %d", numGoroutines, len(keyPairs))
	}

	// Verify all keys are unique
	for i := 0; i < len(keyPairs); i++ {
		for j := i + 1; j < len(keyPairs); j++ {
			if string(keyPairs[i].PrivateKey) == string(keyPairs[j].PrivateKey) {
				t.Errorf("Found duplicate private keys at indices %d and %d", i, j)
			}
		}
	}
}

// Benchmark tests
func BenchmarkSetup(b *testing.B) {
	setupModule := NewSetupModule()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := setupModule.Setup(128)
		if err != nil {
			b.Fatalf("Setup failed: %v", err)
		}
	}
}

func BenchmarkGenerateAuditorKeys(b *testing.B) {
	setupModule := NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := setupModule.GenerateAuditorKeys(params)
		if err != nil {
			b.Fatalf("Key generation failed: %v", err)
		}
	}
}

func BenchmarkGeneratePublisherKeys(b *testing.B) {
	setupModule := NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := setupModule.GeneratePublisherKeys(params)
		if err != nil {
			b.Fatalf("Key generation failed: %v", err)
		}
	}
}

func BenchmarkValidateKeys(b *testing.B) {
	setupModule := NewSetupModule()
	params, err := setupModule.Setup(128)
	if err != nil {
		b.Fatalf("Setup failed: %v", err)
	}

	keyPair, err := setupModule.GenerateAuditorKeys(params)
	if err != nil {
		b.Fatalf("Key generation failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := setupModule.ValidateKeys(keyPair)
		if err != nil {
			b.Fatalf("Key validation failed: %v", err)
		}
	}
}
