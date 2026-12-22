#!/bin/sh
# Installs MAMZO for the current user only: no root, nothing outside the home folder. It deletes nothing.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/MAMZO-app"
case "$data" in /*) ;; *) echo "XDG_DATA_HOME must be a full path."; exit 1 ;; esac
case "$data" in *[\"\\\`\$]*) echo "The path of your home folder holds a character (\" \\ \` or \$) that a menu entry cannot hold."; exit 1 ;; esac
menu=$(printf %s "$app" | sed 's/%/%%/g')
[ -x "$here/MAMZO" ] || { echo "MAMZO is not next to this script."; exit 1; }
[ "$here" != "$app" ] || { echo "MAMZO is already installed. Start it from the applications menu."; exit 0; }
mkdir -p "$app" "$data/applications" "$HOME/.local/bin"
cp -rf "$here/." "$app/"
cat > "$data/applications/mamzo.desktop" <<END
[Desktop Entry]
Type=Application
Name=MAMZO
Comment=Malware triage: look inside a file before you open it
Exec="$menu/MAMZO"
Icon=$app/MAMZO.png
Terminal=false
Categories=System;Security;
StartupWMClass=MAMZO
END
link="$HOME/.local/bin/mamzo"
if [ -e "$link" ] && [ "$(readlink "$link")" != "$app/MAMZO" ]; then
  echo "Note: $link is another program and was left alone."
else
  ln -sf "$app/MAMZO" "$link"
fi
update-desktop-database "$data/applications" 2>/dev/null || true
echo "Done. MAMZO is in the applications menu."
echo "To remove it later, delete $app, $data/applications/mamzo.desktop and $link. Your analyses are in $data/MAMZO."
