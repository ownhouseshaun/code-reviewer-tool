#!/bin/sh
# Installs Code Reviewer for the current user: ~/.local/opt/code-reviewer, a menu entry, and the command.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
DEST="$HOME/.local/opt/code-reviewer"
rm -rf "$DEST" && mkdir -p "$DEST" "$HOME/.local/bin" "$HOME/.local/share/applications"
cp -R "$HERE/CodeReviewer/." "$DEST/"
ln -sf "$DEST/code-reviewer" "$HOME/.local/bin/code-reviewer"
cat > "$HOME/.local/share/applications/code-reviewer.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Code Reviewer
Comment=Review a project's code for security, data protection and AI governance
Exec=$DEST/CodeReviewer
Terminal=false
Categories=Development;
DESKTOP
echo "Installed. Open 'Code Reviewer' from the menu, or run: code-reviewer"
