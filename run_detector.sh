#!/bin/bash
#
# macOS Monitoring Software Detector
# Run this script to compile and execute the detector
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_FILE="$SCRIPT_DIR/Sources/MonitoringDetector.swift"
OUTPUT_FILE="$SCRIPT_DIR/MonitoringDetector.app/Contents/MacOS/MonitoringDetector"

echo "╔══════════════════════════════════════════════════════════╗"
echo "║       macOS Monitoring Software Detector - Builder       ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Check if running on macOS
if [[ "$(uname)" != "Darwin" ]]; then
    echo "⚠️  Warning: This tool is designed for macOS."
    echo "   Running on $(uname) - some features may not work."
    echo ""
fi

# Check if Swift is available
if ! command -v swift &> /dev/null; then
    echo "❌ Error: Swift is not installed or not in PATH"
    echo "   Please install Xcode or Xcode Command Line Tools"
    echo ""
    echo "   Install with: xcode-select --install"
    exit 1
fi

echo "📦 Compiling detector..."
mkdir -p "$(dirname "$OUTPUT_FILE")"

# Compile the Swift source
if swiftc -O -o "$OUTPUT_FILE" "$SOURCE_FILE" 2>/dev/null; then
    echo "✅ Compilation successful!"
    echo ""
    echo "🔍 Running scan..."
    echo ""

    # Run the detector
    "$OUTPUT_FILE"
else
    echo ""
    echo "ℹ️  Compilation not available (not on macOS with Xcode)"
    echo "   Running with Swift interpreter instead..."
    echo ""

    # Run directly with Swift interpreter
    swift "$SOURCE_FILE"
fi
