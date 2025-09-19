# zkA3 Implementation Makefile

.PHONY: build test clean run benchmark deps fmt vet lint

# Build configuration
BINARY_NAME=zka3
BUILD_DIR=bin
CMD_DIR=cmd/zka3

# Go configuration
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOFMT=$(GOCMD) fmt
GOVET=$(GOCMD) vet

# Build the application
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME) ./$(CMD_DIR)
	@echo "Build complete: $(BUILD_DIR)/$(BINARY_NAME)"

# Run the application
run: build
	@echo "Running $(BINARY_NAME)..."
	./$(BUILD_DIR)/$(BINARY_NAME)

# Run tests
test:
	@echo "Running tests..."
	$(GOTEST) -v ./...

# Run tests with coverage
test-coverage:
	@echo "Running tests with coverage..."
	$(GOTEST) -v -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

# Run benchmarks
benchmark:
	@echo "Running benchmarks..."
	$(GOTEST) -bench=. -benchmem ./...

# Run integration tests
test-integration:
	@echo "Running integration tests..."
	$(GOTEST) -v ./test/

# Run cross-chain tests
test-crosschain:
	@echo "Running cross-chain tests..."
	$(GOTEST) -v -run TestCrossChain ./test/

# Run performance benchmarks
benchmark-performance:
	@echo "Running performance benchmarks..."
	$(GOTEST) -bench=Benchmark -benchmem -benchtime=5s ./test/

# Run examples
run-basic-example:
	@echo "Running basic usage example..."
	$(GOCMD) run ./examples/basic_usage/

run-crosschain-example:
	@echo "Running cross-chain scenario example..."
	$(GOCMD) run ./examples/crosschain_scenario/

run-zkproof-demo:
	@echo "Running zero-knowledge proof demo..."
	$(GOCMD) run ./examples/zkproof_demo/

run-comprehensive-demo:
	@echo "Running comprehensive demo..."
	$(GOCMD) run ./examples/comprehensive_demo/

# Run all examples
run-examples: run-basic-example run-crosschain-example run-zkproof-demo run-comprehensive-demo

# Install dependencies
deps:
	@echo "Installing dependencies..."
	$(GOMOD) download
	$(GOMOD) tidy

# Format code
fmt:
	@echo "Formatting code..."
	$(GOFMT) ./...

# Vet code
vet:
	@echo "Vetting code..."
	$(GOVET) ./...

# Clean build artifacts
clean:
	@echo "Cleaning..."
	$(GOCLEAN)
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html

# Development setup
dev-setup: deps
	@echo "Setting up development environment..."
	@echo "Installing development tools..."
	$(GOGET) golang.org/x/tools/cmd/goimports@latest
	@echo "Development setup complete"

# Check code quality
check: fmt vet test
	@echo "Code quality check complete"

# Build for multiple platforms
build-all:
	@echo "Building for multiple platforms..."
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./$(CMD_DIR)
	GOOS=windows GOARCH=amd64 $(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe ./$(CMD_DIR)
	GOOS=darwin GOARCH=amd64 $(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 ./$(CMD_DIR)
	@echo "Multi-platform build complete"

# Help
help:
	@echo "Available targets:"
	@echo "  build                 - Build the application"
	@echo "  run                   - Build and run the application"
	@echo "  test                  - Run tests"
	@echo "  test-coverage         - Run tests with coverage report"
	@echo "  test-integration      - Run integration tests"
	@echo "  test-crosschain       - Run cross-chain tests"
	@echo "  benchmark             - Run benchmarks"
	@echo "  benchmark-performance - Run performance benchmarks"
	@echo "  run-basic-example     - Run basic usage example"
	@echo "  run-crosschain-example- Run cross-chain scenario example"
	@echo "  run-zkproof-demo      - Run zero-knowledge proof demo"
	@echo "  run-comprehensive-demo- Run comprehensive demo"
	@echo "  run-examples          - Run all examples"
	@echo "  deps                  - Install dependencies"
	@echo "  fmt                   - Format code"
	@echo "  vet                   - Vet code"
	@echo "  clean                 - Clean build artifacts"
	@echo "  dev-setup             - Setup development environment"
	@echo "  check                 - Run fmt, vet, and test"
	@echo "  build-all             - Build for multiple platforms"
	@echo "  help                  - Show this help message"