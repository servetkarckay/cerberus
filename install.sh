#!/usr/bin/env bash
# Build Cerberus and install the binary, MCP registration, command and plugin.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCODE_CONFIG="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"
STATE_HOME="${CERBERUS_HOME:-$HOME/.cerberus}"

export PATH="$HOME/.cargo/bin:$PATH"

echo "[1/5] Building cerberus (release)..."
cargo build --release --manifest-path "$REPO/Cargo.toml"

echo "[2/5] Installing binary, plugin and command to $OPENCODE_CONFIG"
mkdir -p "$OPENCODE_CONFIG/bin" \
         "$OPENCODE_CONFIG/cerberus/plugin" \
         "$OPENCODE_CONFIG/commands"
install -m 755 "$REPO/target/release/cerberus" "$OPENCODE_CONFIG/bin/cerberus"
install -m 644 "$REPO/integrations/opencode/plugin/index.ts" \
    "$OPENCODE_CONFIG/cerberus/plugin/index.ts"
install -m 644 "$REPO/integrations/opencode/commands/cerberus.md" \
    "$OPENCODE_CONFIG/commands/cerberus.md"

echo "[3/5] Installing command symlink on PATH (if writable)"
if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  ln -sf "$OPENCODE_CONFIG/bin/cerberus" /usr/local/bin/cerberus
fi

echo "[4/5] Initializing state directory at $STATE_HOME"
mkdir -p "$STATE_HOME"
CERBERUS_HOME="$STATE_HOME" "$OPENCODE_CONFIG/bin/cerberus" init

echo "[5/5] Registering Cerberus MCP server in $OPENCODE_CONFIG/opencode.json"
node - "$OPENCODE_CONFIG" <<'NODE'
const fs = require("node:fs")
const path = require("node:path")
const configDir = process.argv[2]
const configPath = path.join(configDir, "opencode.json")
let config = {}
try {
  config = JSON.parse(fs.readFileSync(configPath, "utf8"))
} catch (error) {
  if (error.code !== "ENOENT") throw error
}
config.plugins = Array.isArray(config.plugins) ? config.plugins : []
const pluginEntry = path.join(configDir, "cerberus", "plugin")
if (!config.plugins.includes(pluginEntry)) config.plugins.push(pluginEntry)
config.mcp = config.mcp && typeof config.mcp === "object" ? config.mcp : {}
config.mcp.cerberus = {
  type: "local",
  command: [path.join(configDir, "bin", "cerberus"), "mcp"],
}
fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 })
NODE

echo "Done. Try: cerberus doctor  or  cerberus scope-init --targets <targets> --authorization-ref <ref>"
