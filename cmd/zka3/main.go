package main

import (
	"fmt"
	"log"

	"zka3-implementation/internal/setup"
)

func main() {
	fmt.Println("zkA3 Implementation - Zero-Knowledge Address Abstraction with Auditability")

	// Initialize system
	setupModule := setup.NewSetupModule()
	params, err := setupModule.Setup(128) // 128-bit security parameter
	if err != nil {
		log.Fatalf("Failed to initialize system: %v", err)
	}

	fmt.Printf("System initialized successfully with CRS length: %d bytes\n", len(params.CRS))
}
