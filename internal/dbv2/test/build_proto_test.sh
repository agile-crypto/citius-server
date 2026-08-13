#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
PROTO_INCLUDES="${PROJECT_ROOT}/proto/server"
OUT_DIR="${PROJECT_ROOT}/internal/dbv2/test"

if ! command -v protoc &> /dev/null; then
    echo -e "${RED}Error: protoc not found. Please install Protocol Buffer compiler.${NC}"
    echo "Visit: https://grpc.io/docs/protoc-installation/"
    exit 1
fi

if ! command -v protoc-gen-go &> /dev/null; then
    echo -e "${RED}Missing: protoc-gen-go${NC}"
    echo "Install with: go install google.golang.org/protobuf/cmd/protoc-gen-go@latest"
    exit 1
fi

if ! command -v protoc-go-inject-tag &> /dev/null; then
    echo -e "${YELLOW}Missing: protoc-go-inject-tag not found (needed for injecting go tags)${NC}"
    echo "Install with: go install github.com/favadi/protoc-go-inject-tag@latest"
    exit 1
fi

mkdir -p "$OUT_DIR"

for proto_file in "$SCRIPT_DIR"/*.proto; do
    echo "Generating: $(basename "$proto_file")"
    protoc \
        -I "$PROTO_INCLUDES" \
        -I "$SCRIPT_DIR" \
        --go_out="$OUT_DIR" \
        --go_opt=paths=source_relative \
        "$proto_file"
done

echo "Injecting go tags into $OUT_DIR..."
protoc-go-inject-tag -input "$OUT_DIR/*.pb.go"

echo "Done. Generated files in $OUT_DIR"
