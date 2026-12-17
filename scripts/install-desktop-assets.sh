#!/bin/sh
# Install desktop launchers and matching icons into a prefix or package root.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
destination="${DESTDIR:-}${PREFIX:-/usr/local}"
install -Dm644 "$root/data/icons/firewall-manager.svg" "$destination/share/icons/hicolor/scalable/apps/firewall-manager.svg"
install -Dm644 "$root/data/icons/io.github.yeager.FirewallManager.svg" "$destination/share/icons/hicolor/scalable/apps/io.github.yeager.FirewallManager.svg"
install -Dm644 "$root/data/icons/se.danielnylander.firewall-manager.svg" "$destination/share/icons/hicolor/scalable/apps/se.danielnylander.firewall-manager.svg"
install -Dm644 "$root/data/se.danielnylander.firewall-manager.desktop" "$destination/share/applications/se.danielnylander.firewall-manager.desktop"
install -Dm644 "$root/data/io.github.yeager.FirewallManager.desktop" "$destination/share/applications/io.github.yeager.FirewallManager.desktop"
