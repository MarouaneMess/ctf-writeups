#!/usr/bin/env sh
# Build the site and collect a clean, deployable copy in ./docs.
#
# Usage:
#   ./deploy.sh
#   SITE_URL="https://c0ff33.github.io/ctf-writeups" ./deploy.sh
#
# The docs/ folder is what you upload or point a static host at.
set -eu
cd "$(dirname "$0")"

if ! python3 -c 'import markdown, pygments' >/dev/null 2>&1; then
    echo "Missing dependencies. Install them with:"
    echo "  python3 -m pip install -r requirements.txt"
    exit 1
fi

python3 build.py

rm -rf docs
mkdir -p docs
cp -R index.html 404.html robots.txt assets writeups categories events docs/
touch docs/.nojekyll

echo
echo "Deployable site written to: $(pwd)/docs"
du -sh docs
