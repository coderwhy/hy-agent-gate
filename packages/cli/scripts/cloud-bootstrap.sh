#!/usr/bin/env sh
# Standardized cloud sandbox bootstrap script served directly by your hy-agent-gate server.
# Works in Claude Projects, Codex Cloud, Cursor Cloud, Docker, Daytona, E2B, and Fly.io.
set -eu

GATE_URL="${HY_AGENT_GATE_URL:-__HY_AGENT_GATE_URL__}"
INSTALL_DIR="${HY_AGENT_GATE_BIN_DIR:-$HOME/.local/bin}"

if ! command -v node >/dev/null 2>&1; then
  echo "[hy-agent-gate] Error: Node.js 22+ is required in this sandbox." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
TARGET="$INSTALL_DIR/hy-agent-gate"

echo "[hy-agent-gate] Installing zero-dependency CLI from $GATE_URL/cli/hy-agent-gate.mjs ..."
curl -fsSL "$GATE_URL/cli/hy-agent-gate.mjs" -o "$TARGET"
chmod +x "$TARGET"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) export PATH="$INSTALL_DIR:$PATH" ;;
esac

echo "[hy-agent-gate] Installed to $TARGET"
echo "[hy-agent-gate] Default gateway: $GATE_URL"
echo ""
echo "Quick usage:"
echo "  eval \"\$(HY_AGENT_GATE_URL=$GATE_URL $TARGET env --providers openai,deepseek --max-usd 5 --reason 'Cloud coding task')\""
echo "  HY_AGENT_GATE_URL=$GATE_URL $TARGET run --providers anthropic --max-usd 5 --reason 'Run agent' -- <your-command>"
