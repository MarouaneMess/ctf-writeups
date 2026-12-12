#!/usr/bin/env sh
# Serve the generated site on http://localhost:8080 (or the port given).
cd "$(dirname "$0")"
exec python3 -m http.server "${1:-8080}"
