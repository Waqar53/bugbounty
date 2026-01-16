#!/bin/bash

echo "🚀 BugBountyAI Setup Script"
echo "==========================="

# Check Python version
python_version=$(python3 --version 2>&1 | grep -oE '[0-9]+\.[0-9]+')
echo "Python version: $python_version"

# Create virtual environment
echo "📦 Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install dependencies
echo "📚 Installing dependencies..."
pip install -r requirements.txt

# Create necessary directories
mkdir -p logs reports data

# Copy environment file
if [ ! -f .env ]; then
    echo "📝 Creating .env file..."
    cp .env.example .env
fi

echo ""
echo "✅ Setup complete!"
echo ""
echo "🔧 Next steps:"
echo "   1. Activate venv: source venv/bin/activate"
echo "   2. (Optional) Install Ollama: curl -fsSL https://ollama.com/install.sh | sh"
echo "   3. (Optional) Start database: docker-compose up -d postgres redis"
echo "   4. Initialize database: python -m src.cli init"
echo "   5. Run a scan: python -m src.cli scan http://target-url.com"
echo ""
echo "📖 API Mode:"
echo "   python -m src.cli serve"
echo "   Then visit http://localhost:8000/docs"
