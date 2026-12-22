#!/bin/sh
# Installs MAMZO for the current user only: no root, nothing outside the home folder. It deletes nothing.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/MAMZO-app"
[ -x "$here/MAMZO" ] || { echo "MAMZO is not next to this script."; exit 1; }
[ "$here" != "$app" ] || { echo "MAMZO is already installed. Start it from the applications menu."; exit 0; }
mkdir -p "$app" "$data/applications" "$HOME/.local/bin"
cp -rf "$here/." "$app/"
cat > "$data/applications/mamzo.desktop" <<END
[Desktop Entry]
Type=Application
Name=MAMZO
Comment=Malware triage: look inside a file before you open it
Exec="$app/MAMZO"
Icon=$app/MAMZO.png
Terminal=false
Categories=System;Security;
StartupWMClass=MAMZO
END
ln -sf "$app/MAMZO" "$HOME/.local/bin/mamzo"
update-desktop-database "$data/applications" 2>/dev/null || true
echo "Done. MAMZO is in the applications menu."
echo "To remove it later, delete $app and $data/applications/mamzo.desktop. Your analyses are in $data/MAMZO."
