# Makefile for PyAirtable Auth Service

# Variables
APP_NAME = pyairtable-auth-service
DOCKER_IMAGE = pyairtable/auth-service
VERSION ?= latest
NAMESPACE = pyairtable-auth

# Go variables
GOCMD = go
GOBUILD = $(GOCMD) build
GOCLEAN = $(GOCMD) clean
GOTEST = $(GOCMD) test
GOGET = $(GOCMD) get
GOMOD = $(GOCMD) mod
BINARY_NAME = auth-service
BINARY_PATH = ./cmd/auth

# Docker variables
DOCKERFILE = Dockerfile
DOCKER_CONTEXT = .

.PHONY: help build test clean run docker-build docker-run k8s-deploy k8s-delete minikube-setup

help: ## Display this help screen
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

# Development commands
build: ## Build the Go application
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GOBUILD) -v -o $(BINARY_NAME) $(BINARY_PATH)

build-local: ## Build for local development
	$(GOBUILD) -v -o $(BINARY_NAME) $(BINARY_PATH)

test: ## Run tests
	$(GOTEST) -v ./...

test-coverage: ## Run tests with coverage
	$(GOTEST) -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out

test-race: ## Run tests with race detection
	$(GOTEST) -race -short ./...

benchmark: ## Run benchmarks
	$(GOTEST) -bench=. -benchmem ./...

clean: ## Clean build artifacts
	$(GOCLEAN)
	rm -f $(BINARY_NAME)
	rm -f coverage.out

deps: ## Download dependencies
	$(GOMOD) download
	$(GOMOD) tidy

run: ## Run the application locally
	$(GOCMD) run $(BINARY_PATH)

# Docker commands
docker-build: ## Build Docker image
	docker build -t $(DOCKER_IMAGE):$(VERSION) -f $(DOCKERFILE) $(DOCKER_CONTEXT)

docker-run: ## Run Docker container
	docker run -p 8080:8080 --env-file .env $(DOCKER_IMAGE):$(VERSION)

docker-compose-up: ## Start all services with docker-compose
	docker-compose up -d

docker-compose-down: ## Stop all services with docker-compose
	docker-compose down

docker-compose-logs: ## Show docker-compose logs
	docker-compose logs -f

# Minikube commands
minikube-setup: ## Setup minikube for local development
	@echo "Setting up minikube..."
	minikube start --driver=docker --memory=4096 --cpus=2
	minikube addons enable ingress
	minikube addons enable metrics-server
	@echo "Minikube setup complete!"

minikube-build: ## Build image in minikube
	eval $$(minikube docker-env) && docker build -t $(DOCKER_IMAGE):$(VERSION) .

minikube-deploy: minikube-build ## Deploy to minikube
	kubectl apply -k deployments/k8s/
	kubectl wait --for=condition=available --timeout=300s deployment/auth-service-deployment -n $(NAMESPACE)

minikube-port-forward: ## Port forward auth service
	kubectl port-forward service/auth-service 8080:80 -n $(NAMESPACE)

minikube-dashboard: ## Open minikube dashboard
	minikube dashboard

# Kubernetes commands
k8s-create-namespace: ## Create Kubernetes namespace
	kubectl create namespace $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f -

k8s-deploy: ## Deploy to Kubernetes
	kubectl apply -k deployments/k8s/

k8s-delete: ## Delete from Kubernetes
	kubectl delete -k deployments/k8s/

k8s-status: ## Check deployment status
	kubectl get all -n $(NAMESPACE)

k8s-logs: ## Show application logs
	kubectl logs -f deployment/auth-service-deployment -n $(NAMESPACE)

k8s-describe: ## Describe deployment
	kubectl describe deployment auth-service-deployment -n $(NAMESPACE)

k8s-restart: ## Restart deployment
	kubectl rollout restart deployment/auth-service-deployment -n $(NAMESPACE)

# Database commands
db-migrate-up: ## Run database migrations up
	migrate -path ./migrations -database "postgres://postgres:postgres@localhost:5432/pyairtable_auth?sslmode=disable" up

db-migrate-down: ## Run database migrations down
	migrate -path ./migrations -database "postgres://postgres:postgres@localhost:5432/pyairtable_auth?sslmode=disable" down

db-reset: ## Reset database
	migrate -path ./migrations -database "postgres://postgres:postgres@localhost:5432/pyairtable_auth?sslmode=disable" drop -f
	migrate -path ./migrations -database "postgres://postgres:postgres@localhost:5432/pyairtable_auth?sslmode=disable" up

# Code quality commands
lint: ## Run linter
	golangci-lint run

format: ## Format code
	$(GOCMD) fmt ./...
	goimports -w .

vet: ## Run go vet
	$(GOCMD) vet ./...

security: ## Run security check
	gosec ./...

# Development workflow
dev-setup: deps ## Setup development environment
	@echo "Installing development tools..."
	$(GOGET) github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	$(GOGET) golang.org/x/tools/cmd/goimports@latest
	$(GOGET) github.com/securecodewarrior/go-security-checker/cmd/gosec@latest
	@echo "Development setup complete!"

dev-start: docker-compose-up ## Start development environment
	@echo "Development environment started!"
	@echo "Auth service will be available at: http://localhost:8080"
	@echo "MailHog UI available at: http://localhost:8025"
	@echo "Prometheus available at: http://localhost:9090"

dev-stop: docker-compose-down ## Stop development environment

dev-reset: dev-stop docker-compose-up ## Reset development environment

# Full local development cycle
local-full: minikube-setup minikube-deploy ## Full local setup with minikube
	@echo "Waiting for services to be ready..."
	sleep 30
	@echo "Setting up port forwarding..."
	kubectl port-forward service/auth-service 8080:80 -n $(NAMESPACE) &
	@echo "Auth service available at: http://localhost:8080"
	@echo "API documentation: http://localhost:8080/swagger/"
	@echo "Health check: http://localhost:8080/health"

# CI/CD helpers
ci-test: deps test lint vet ## Run CI tests
	@echo "All CI tests passed!"

ci-build: deps build docker-build ## Build for CI
	@echo "CI build complete!"

# Default target
.DEFAULT_GOAL := help