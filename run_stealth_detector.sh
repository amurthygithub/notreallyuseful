#!/bin/bash
#
# Stealth Monitoring Detector Runner
#
# This script compiles and runs the stealth monitoring detector.
# The detector operates 100% OFFLINE and disguises itself as a browser process.
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$SCRIPT_DIR/Sources/StealthDetector"
OUTPUT_DIR="$SCRIPT_DIR/.build"
BINARY_NAME="com.apple.WebKit.WebContent"  # Disguised binary name

# Parse arguments
ARGS=""
COMPILE_ONLY=false

for arg in "$@"; do
    case $arg in
        --compile-only)
            COMPILE_ONLY=true
            ;;
        *)
            ARGS="$ARGS $arg"
            ;;
    esac
done

# Check platform
if [[ "$(uname)" != "Darwin" ]]; then
    echo "⚠️  Warning: This tool is designed for macOS."
    echo "   Running on $(uname) - detection features will be limited."
    echo ""
fi

# Check for Swift
if ! command -v swiftc &> /dev/null; then
    echo "❌ Swift compiler not found."
    echo "   Install Xcode Command Line Tools: xcode-select --install"
    exit 1
fi

# Create build directory (using system-like path naming)
mkdir -p "$OUTPUT_DIR"

# Combine all source files
COMBINED_SOURCE="$OUTPUT_DIR/.swift_cache_$(date +%s).swift"

echo "// Auto-generated combined source" > "$COMBINED_SOURCE"
cat "$SOURCE_DIR/StealthFramework.swift" >> "$COMBINED_SOURCE"
echo "" >> "$COMBINED_SOURCE"
cat "$SOURCE_DIR/MonitoringDatabase.swift" >> "$COMBINED_SOURCE"
echo "" >> "$COMBINED_SOURCE"
cat "$SOURCE_DIR/MonitoringProfileAnalyzer.swift" >> "$COMBINED_SOURCE"
echo "" >> "$COMBINED_SOURCE"
cat "$SOURCE_DIR/Main.swift" >> "$COMBINED_SOURCE"

# Compile with optimization
echo "🔧 Compiling stealth detector..."

BINARY_PATH="$OUTPUT_DIR/$BINARY_NAME"

if swiftc -O -whole-module-optimization \
    -o "$BINARY_PATH" \
    "$COMBINED_SOURCE" \
    -framework Foundation \
    -framework Security \
    2>/dev/null; then

    echo "✅ Compilation successful"

    # Clean up source file
    rm -f "$COMBINED_SOURCE"

    if [ "$COMPILE_ONLY" = true ]; then
        echo "📦 Binary created at: $BINARY_PATH"
        exit 0
    fi

    # Run the detector
    echo "🚀 Launching detector..."
    echo ""

    "$BINARY_PATH" $ARGS

else
    echo "⚠️  Compilation failed or not on macOS with full Xcode"
    echo "   Falling back to Swift interpreter..."
    echo ""

    # Run with Swift interpreter (slower but works without full Xcode)
    swift "$COMBINED_SOURCE" $ARGS

    # Clean up
    rm -f "$COMBINED_SOURCE"
fi

# Clean up build artifacts
if [ -f "$BINARY_PATH" ]; then
    # Securely delete the binary after use
    if command -v srm &> /dev/null; then
        srm -sz "$BINARY_PATH" 2>/dev/null || rm -f "$BINARY_PATH"
    else
        rm -f "$BINARY_PATH"
    fi
fi
