#!/bin/bash

# PyAirtable Auth Service Local Setup Script
set -e

echo "🚀 Setting up PyAirtable Auth Service for local development..."

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}✓${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

# Check if required tools are installed
check_requirements() {
    echo "Checking requirements..."
    
    # Check Docker
    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    print_status "Docker is installed"
    
    # Check Docker Compose
    if ! command -v docker-compose &> /dev/null; then
        print_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    print_status "Docker Compose is installed"
    
    # Check Minikube
    if ! command -v minikube &> /dev/null; then
        print_warning "Minikube is not installed. Install it if you plan to use Kubernetes locally."
    else
        print_status "Minikube is installed"
    fi
    
    # Check kubectl
    if ! command -v kubectl &> /dev/null; then
        print_warning "kubectl is not installed. Install it if you plan to use Kubernetes."
    else
        print_status "kubectl is installed"
    fi
    
    # Check Go
    if ! command -v go &> /dev/null; then
        print_error "Go is not installed. Please install Go 1.22 or later."
        exit 1
    fi
    print_status "Go is installed"
}

# Setup environment file
setup_env() {
    echo "Setting up environment configuration..."
    
    if [ ! -f .env ]; then
        cp .env.example .env
        print_status "Created .env file from .env.example"
        print_warning "Please update the OAuth credentials in .env file"
    else
        print_status ".env file already exists"
    fi
}

# Setup Go dependencies
setup_go() {
    echo "Setting up Go dependencies..."
    go mod download
    go mod tidy
    print_status "Go dependencies are ready"
}

# Build the application
build_app() {
    echo "Building the application..."
    make build-local
    print_status "Application built successfully"
}

# Setup Docker Compose
setup_docker_compose() {
    echo "Setting up Docker Compose services..."
    
    # Stop any existing services
    docker-compose down &> /dev/null || true
    
    # Pull images
    docker-compose pull
    
    # Build auth service image
    docker-compose build auth-service
    
    print_status "Docker Compose is ready"
}

# Setup Minikube (optional)
setup_minikube() {
    if command -v minikube &> /dev/null; then
        echo "Setting up Minikube..."
        
        # Check if minikube is running
        if minikube status &> /dev/null; then
            print_status "Minikube is already running"
        else
            print_warning "Starting Minikube (this may take a few minutes)..."
            minikube start --driver=docker --memory=4096 --cpus=2
            minikube addons enable ingress
            minikube addons enable metrics-server
            print_status "Minikube is ready"
        fi
    else
        print_warning "Skipping Minikube setup (not installed)"
    fi
}

# Create database init script
create_db_init() {
    mkdir -p scripts
    cat << 'EOF' > scripts/init-db.sql
-- Initialize PyAirtable Auth Database
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create additional databases for testing
CREATE DATABASE pyairtable_auth_test;

-- Grant permissions
GRANT ALL PRIVILEGES ON DATABASE pyairtable_auth TO postgres;
GRANT ALL PRIVILEGES ON DATABASE pyairtable_auth_test TO postgres;
EOF
    print_status "Database initialization script created"
}

# Create Prometheus config
create_prometheus_config() {
    mkdir -p deployments/docker
    cat << 'EOF' > deployments/docker/prometheus.yml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: 'auth-service'
    static_configs:
      - targets: ['auth-service:8080']
    metrics_path: /metrics
    scrape_interval: 30s

  - job_name: 'postgres-exporter'
    static_configs:
      - targets: ['postgres-exporter:9187']
    scrape_interval: 30s

  - job_name: 'redis-exporter'
    static_configs:
      - targets: ['redis-exporter:9121']
    scrape_interval: 30s
EOF
    print_status "Prometheus configuration created"
}

# Run setup
main() {
    echo "🔧 PyAirtable Auth Service Local Setup"
    echo "======================================"
    
    check_requirements
    setup_env
    setup_go
    create_db_init
    create_prometheus_config
    build_app
    setup_docker_compose
    setup_minikube
    
    echo ""
    echo "🎉 Setup complete!"
    echo ""
    echo "Next steps:"
    echo "1. Update OAuth credentials in .env file"
    echo "2. Start the development environment:"
    echo "   make dev-start"
    echo ""
    echo "Or start with Kubernetes:"
    echo "   make local-full"
    echo ""
    echo "Useful commands:"
    echo "• make help                 - Show all available commands"
    echo "• make dev-start           - Start Docker Compose services"
    echo "• make minikube-deploy     - Deploy to Minikube"
    echo "• make k8s-logs           - View application logs"
    echo ""
    echo "Access points:"
    echo "• Auth Service: http://localhost:8080"
    echo "• API Docs: http://localhost:8080/swagger/"
    echo "• Health: http://localhost:8080/health"
    echo "• MailHog UI: http://localhost:8025"
    echo "• Prometheus: http://localhost:9090"
}

# Run the main function
main "$@"