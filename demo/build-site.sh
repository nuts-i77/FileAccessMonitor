#!/usr/bin/env bash
# Builds the GitHub Pages site: the web GUI from wwwroot/ with demo/mock-api.js in front of it, under demo/.
# Usage: demo/build-site.sh [output folder, default _site]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(dirname "$here")"
out="${1:-$repo/_site}"

rm -rf "$out"
mkdir -p "$out/demo"
cp -R "$repo/wwwroot/." "$out/demo/"
cp "$here/mock-api.js" "$out/demo/js/mock-api.js"

# The version the demo shows: DEMO_VERSION (the workflow passes the latest release tag), else the one in mock-api.js
if [ -n "${DEMO_VERSION:-}" ]; then
  sed -i "s/^  const VERSION = '[^']*';/  const VERSION = '${DEMO_VERSION#v}';/" "$out/demo/js/mock-api.js"
fi

index="$out/demo/index.html"
grep -q '<link rel="stylesheet" href="css/style.css">' "$index" || { echo "index.html changed: cannot place the demo script" >&2; exit 1; }
# The mock runs before any GUI script: it signs in and answers /api/*
sed -i 's#<link rel="stylesheet" href="css/style.css">#&\n  <script src="js/mock-api.js"></script>#' "$index"

# Paths from the site root do not work below /FileAccessMonitor/ on GitHub Pages
grep -q "location.replace('/login.html')" "$out/demo/js/app.js" || { echo "app.js changed: cannot redirect sign-out" >&2; exit 1; }
sed -i "s#location.replace('/login.html')#location.replace('login.html')#g" "$out/demo/js/app.js"

# No sign-in in the demo: signing out or an expired session lands back in the GUI
cat > "$out/demo/login.html" <<'HTML'
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>FileAccessMonitor demo</title>
<meta http-equiv="refresh" content="0; url=./"></head>
<body><a href="./">FileAccessMonitor demo</a></body></html>
HTML

cat > "$out/index.html" <<'HTML'
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>FileAccessMonitor</title>
<meta http-equiv="refresh" content="0; url=demo/"></head>
<body><a href="demo/">FileAccessMonitor online demo</a></body></html>
HTML
touch "$out/.nojekyll"
echo "Built $out"
