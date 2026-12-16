#!/bin/bash
# Double-click to open MAMZO.app. If it is not built yet, see "Build from source" in README.md.
cd "$(dirname "$0")"
if [ ! -d MAMZO.app ]; then
  echo "MAMZO.app is not here. Download it from the Releases page or build it (README.md, Build from source)."
  read -p "Press Enter to close"; exit 1
fi
open MAMZO.app
