#!/bin/bash

# Enhanced ACIS Ultimate CLI - Installation Script
# Advanced Cybersecurity Intelligence System

set -e  # Exit on any error

echo "╔══════════════════════════════════════════════════════════════════════════════╗"
echo "║                     Enhanced ACIS Ultimate CLI Installer                    ║"
echo "║              Advanced Cybersecurity Intelligence System                      ║"
echo "╚══════════════════════════════════════════════════════════════════════════════╝"
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if running as root
if [[ $EUID -eq 0 ]]; then
   print_error "This script should not be run as root for security reasons."
   print_status "Please run as a regular user. The script will use sudo when needed."
   exit 1
fi

# Check operating system
print_status "Detecting operating system..."
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
    print_success "Linux detected"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    OS="macos"
    print_success "macOS detected"
else
    print_error "Unsupported operating system: $OSTYPE"
    exit 1
fi

# Check Python version
print_status "Checking Python installation..."
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
    PYTHON_MAJOR=$(echo $PYTHON_VERSION | cut -d'.' -f1)
    PYTHON_MINOR=$(echo $PYTHON_VERSION | cut -d'.' -f2)
    
    if [[ $PYTHON_MAJOR -eq 3 && $PYTHON_MINOR -ge 8 ]]; then
        print_success "Python $PYTHON_VERSION found"
    else
        print_error "Python 3.8+ required, found $PYTHON_VERSION"
        exit 1
    fi
else
    print_error "Python 3 not found. Please install Python 3.8 or later."
    exit 1
fi

# Check pip
print_status "Checking pip installation..."
if command -v pip3 &> /dev/null; then
    print_success "pip3 found"
else
    print_error "pip3 not found. Installing pip..."
    if [[ "$OS" == "linux" ]]; then
        sudo apt-get update
        sudo apt-get install -y python3-pip
    elif [[ "$OS" == "macos" ]]; then
        curl https://bootstrap.pypa.io/get-pip.py -o get-pip.py
        python3 get-pip.py
        rm get-pip.py
    fi
fi

# Install system dependencies
print_status "Installing system dependencies..."
if [[ "$OS" == "linux" ]]; then
    # Detect Linux distribution
    if command -v apt-get &> /dev/null; then
        print_status "Debian/Ubuntu detected, installing dependencies..."
        sudo apt-get update
        sudo apt-get install -y \
            python3-dev \
            libpcap-dev \
            build-essential \
            libssl-dev \
            libffi-dev \
            python3-tk \
            nmap \
            net-tools \
            iputils-ping \
            curl \
            wget
    elif command -v yum &> /dev/null; then
        print_status "RedHat/CentOS detected, installing dependencies..."
        sudo yum update -y
        sudo yum install -y \
            python3-devel \
            libpcap-devel \
            gcc \
            openssl-devel \
            libffi-devel \
            tkinter \
            nmap \
            net-tools \
            iputils \
            curl \
            wget
    elif command -v pacman &> /dev/null; then
        print_status "Arch Linux detected, installing dependencies..."
        sudo pacman -Syu --noconfirm
        sudo pacman -S --noconfirm \
            python \
            libpcap \
            base-devel \
            openssl \
            libffi \
            tk \
            nmap \
            net-tools \
            iputils \
            curl \
            wget
    else
        print_warning "Unknown Linux distribution. Please install dependencies manually."
    fi
elif [[ "$OS" == "macos" ]]; then
    print_status "macOS detected, checking for Homebrew..."
    if command -v brew &> /dev/null; then
        print_success "Homebrew found"
        brew update
        brew install libpcap nmap
    else
        print_warning "Homebrew not found. Please install Homebrew first: https://brew.sh"
    fi
fi

# Create virtual environment
print_status "Creating Python virtual environment..."
if [[ -d "venv" ]]; then
    print_warning "Virtual environment already exists, removing..."
    rm -rf venv
fi

python3 -m venv venv
source venv/bin/activate
print_success "Virtual environment created and activated"

# Upgrade pip in virtual environment
print_status "Upgrading pip in virtual environment..."
pip install --upgrade pip setuptools wheel

# Install Python dependencies
print_status "Installing Python dependencies..."
if [[ -f "requirements.txt" ]]; then
    pip install -r requirements.txt
    print_success "Python dependencies installed"
else
    print_error "requirements.txt not found"
    exit 1
fi

# Set up Enhanced ACIS Ultimate CLI
print_status "Setting up Enhanced ACIS Ultimate CLI..."

# Create symlink for global access (optional)
INSTALL_DIR="$HOME/.local/bin"
mkdir -p "$INSTALL_DIR"

# Create wrapper script
cat > "$INSTALL_DIR/enhanced-acis" << 'EOF'
#!/bin/bash
# Enhanced ACIS Ultimate CLI Wrapper Script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACIS_DIR="$(dirname "$SCRIPT_DIR")/enhanced-acis-ultimate-cli"

if [[ -d "$ACIS_DIR/venv" ]]; then
    source "$ACIS_DIR/venv/bin/activate"
    python3 "$ACIS_DIR/enhanced_acis_ultimate.py" "$@"
else
    echo "Error: Enhanced ACIS virtual environment not found"
    echo "Please run the installer again"
    exit 1
fi
EOF

chmod +x "$INSTALL_DIR/enhanced-acis"

# Add to PATH if not already there
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
    print_status "Added $HOME/.local/bin to PATH in ~/.bashrc"
fi

# Create desktop entry (Linux only)
if [[ "$OS" == "linux" ]]; then
    DESKTOP_DIR="$HOME/.local/share/applications"
    mkdir -p "$DESKTOP_DIR"
    
    cat > "$DESKTOP_DIR/enhanced-acis.desktop" << EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Enhanced ACIS Ultimate
Comment=Advanced Cybersecurity Intelligence System
Exec=$INSTALL_DIR/enhanced-acis
Icon=security-high
Terminal=true
Categories=Network;Security;System;
Keywords=cybersecurity;network;security;monitoring;
EOF
    
    print_success "Desktop entry created"
fi

# Test installation
print_status "Testing installation..."
if python3 enhanced_acis_ultimate.py help &> /dev/null; then
    print_success "Enhanced ACIS Ultimate CLI installed successfully!"
else
    print_error "Installation test failed"
    exit 1
fi

# Final instructions
echo ""
echo "╔══════════════════════════════════════════════════════════════════════════════╗"
echo "║                        Installation Complete!                               ║"
echo "╚══════════════════════════════════════════════════════════════════════════════╝"
echo ""
print_success "Enhanced ACIS Ultimate CLI has been installed successfully!"
echo ""
echo -e "${CYAN}🚀 Quick Start:${NC}"
echo -e "  ${GREEN}1.${NC} Activate virtual environment: ${YELLOW}source venv/bin/activate${NC}"
echo -e "  ${GREEN}2.${NC} Start the system: ${YELLOW}python3 enhanced_acis_ultimate.py start${NC}"
echo -e "  ${GREEN}3.${NC} Monitor network: ${YELLOW}python3 enhanced_acis_ultimate.py monitor${NC}"
echo -e "  ${GREEN}4.${NC} Run demonstration: ${YELLOW}python3 enhanced_acis_ultimate.py demo${NC}"
echo ""
echo -e "${CYAN}🔧 Global Access:${NC}"
echo -e "  After restarting your terminal, you can use: ${YELLOW}enhanced-acis [command]${NC}"
echo ""
echo -e "${CYAN}📚 Available Commands:${NC}"
echo -e "  ${YELLOW}start${NC}    - Start Enhanced ACIS Ultimate system"
echo -e "  ${YELLOW}stop${NC}     - Stop Enhanced ACIS Ultimate system"
echo -e "  ${YELLOW}status${NC}   - Show detailed system status"
echo -e "  ${YELLOW}scan${NC}     - Perform immediate network scan"
echo -e "  ${YELLOW}monitor${NC}  - Start live monitoring mode"
echo -e "  ${YELLOW}demo${NC}     - Run comprehensive demonstration"
echo -e "  ${YELLOW}help${NC}     - Show help information"
echo ""
echo -e "${PURPLE}🛡️ Enhanced ACIS Ultimate Features:${NC}"
echo -e "  🧬 Cyber Stem Cells with 8 specialized cell types"
echo -e "  🔊 Submarine-style sonar network reconnaissance"
echo -e "  🧠 Predictive Intelligence 2.0 with 72-hour forecasting"
echo -e "  ⚛️ Quantum-enhanced security framework"
echo -e "  🛡️ Biological-inspired adaptive immune response"
echo ""
print_success "Your network is ready for advanced cybersecurity protection!"
echo ""
