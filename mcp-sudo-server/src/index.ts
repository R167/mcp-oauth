#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { McpSudoServer } from "./server.js";
import { ConfigSchema, type Config } from "./types.js";
import { createApprovalInterface } from "./approval/interface.js";

// Parse command line arguments
function parseArgs(): { config?: string; mode?: string } {
  const args: { config?: string; mode?: string } = {};

  for (let i = 2; i < process.argv.length; i++) {
    const arg = process.argv[i];
    if (arg === "--config" && process.argv[i + 1]) {
      args.config = process.argv[++i];
    } else if (arg.startsWith("--config=")) {
      args.config = arg.slice("--config=".length);
    } else if (arg === "--mode" && process.argv[i + 1]) {
      args.mode = process.argv[++i];
    } else if (arg.startsWith("--mode=")) {
      args.mode = arg.slice("--mode=".length);
    } else if (arg === "--help" || arg === "-h") {
      console.error(`
MCP Sudo Server - Execute sudo commands with human approval

Usage: mcp-sudo-server [options]

Options:
  --config <path>    Path to configuration file (JSON)
  --mode <mode>      Approval mode: interactive, tmux, or file
                     (overrides config file setting)
  --help, -h         Show this help message

Environment Variables:
  MCP_SUDO_CONFIG    Path to configuration file
  MCP_SUDO_MODE      Approval mode

Examples:
  mcp-sudo-server
  mcp-sudo-server --mode=tmux
  mcp-sudo-server --config=/path/to/config.json

For Claude Code integration, add to your MCP configuration:
{
  "mcpServers": {
    "sudo": {
      "command": "node",
      "args": ["/path/to/mcp-sudo-server/dist/index.js"]
    }
  }
}
`);
      process.exit(0);
    }
  }

  return args;
}

// Load configuration
function loadConfig(configPath?: string): Partial<Config> {
  // Priority: CLI arg > env var > default locations
  const paths = [
    configPath,
    process.env.MCP_SUDO_CONFIG,
    path.join(os.homedir(), ".mcp-sudo", "config.json"),
    path.join(process.cwd(), "config", "default.json"),
  ].filter(Boolean) as string[];

  for (const p of paths) {
    const expandedPath = p.replace(/^~/, os.homedir());
    if (fs.existsSync(expandedPath)) {
      try {
        const content = fs.readFileSync(expandedPath, "utf-8");
        return JSON.parse(content);
      } catch (error) {
        process.stderr.write(
          `Warning: Failed to parse config at ${p}: ${error}\n`
        );
      }
    }
  }

  return {};
}

async function main() {
  const args = parseArgs();
  const config = loadConfig(args.config);

  // Override mode from CLI/env
  const mode =
    args.mode ||
    process.env.MCP_SUDO_MODE ||
    config.approval_mode ||
    "interactive";

  if (
    mode !== "interactive" &&
    mode !== "tmux" &&
    mode !== "file"
  ) {
    process.stderr.write(
      `Invalid approval mode: ${mode}. Use interactive, tmux, or file.\n`
    );
    process.exit(1);
  }

  config.approval_mode = mode as "interactive" | "tmux" | "file";

  // Create approval interface
  const approval = createApprovalInterface(mode as "interactive" | "tmux" | "file");

  // Create our sudo server
  const sudoServer = new McpSudoServer(config, approval);

  // Create MCP server
  const server = new Server(
    {
      name: "mcp-sudo-server",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  // Register tools handler
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return {
      tools: sudoServer.getTools(),
    };
  });

  // Register tool call handler
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    return await sudoServer.handleToolCall(name, args ?? {});
  });

  // Handle shutdown
  process.on("SIGINT", () => {
    sudoServer.cleanup();
    process.exit(0);
  });

  process.on("SIGTERM", () => {
    sudoServer.cleanup();
    process.exit(0);
  });

  // Start the server
  const transport = new StdioServerTransport();
  await server.connect(transport);

  process.stderr.write(
    `MCP Sudo Server started (mode: ${mode})\n`
  );
}

main().catch((error) => {
  process.stderr.write(`Fatal error: ${error}\n`);
  process.exit(1);
});
