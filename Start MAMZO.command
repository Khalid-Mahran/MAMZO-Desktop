#!/bin/bash
# Double-click to open MAMZO. First run builds the app (needs internet once).
cd "$(dirname "$0")"
if [ ! -d MAMZO.app ]; then
  echo "First run: building MAMZO.app ..."
  ./build_app.sh || { echo "Build failed."; read -p "Press Enter to close"; exit 1; }
fi
open MAMZO.app
