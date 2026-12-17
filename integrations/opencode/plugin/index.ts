/**
 * Cerberus for OpenCode 2.x - MCP stdio server, registered in opencode.json.
 *
 * This thin plugin exists only for awareness: it appends a short line to the
 * session context so the agent knows the Cerberus gate is active and that
 * security-testing commands must go through `cerberus run -- <cmd>` (which
 * enforces the written scope). All enforcement lives in the Rust binary and
 * its MCP tools; the plugin never bypasses or weakens anything.
 */
import { homedir } from "node:os"
import { join } from "node:path"

const binary = () =>
  process.env.CERBERUS_BIN?.trim() || join(homedir(), ".config", "opencode", "bin", "cerberus")

const AWARENESS = `# Cerberus authorized-testing harness (active)
A Cerberus MCP server is attached to this session. Any security-testing tooling
must run through it: ask Cerberus tools (cerberus_gate_check, cerberus_tool_run,
...) or the \`cerberus\` CLI. Cerberus is deny-by-default: without a written,
explicitly authorized scope.toml every command is refused, and only allowlisted,
in-scope commands execute with evidence capture and audit. Testing systems
without explicit authorization is strictly prohibited.`

async function setup(ctx: any) {
  try {
    await ctx.session.hook("context", async (e: any) => {
      if (!Array.isArray(e.system)) return
      const text = AWARENESS
      const already = e.system.some((entry: any) =>
        typeof entry === "object" && entry !== null && entry.text === text,
      )
      if (!already) e.system.push({ type: "text", text })
    })
  } catch {
    /* hook not available on this OpenCode release; fail open */
  }
  return () => {}
}

export default {
  id: "cerberus",
  setup,
}
