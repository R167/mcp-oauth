import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import {
  type Config,
  ConfigSchema,
  type SudoRequest,
  SudoRequestInputSchema,
  SudoStatusInputSchema,
  SudoHistoryInputSchema,
  type RequestStatus,
} from "./types.js";
import { AuditLogger } from "./logger/audit.js";
import { SudoExecutor } from "./executor/sudo.js";
import type { ApprovalInterface } from "./approval/interface.js";

export class McpSudoServer {
  private config: Config;
  private logger: AuditLogger;
  private executor: SudoExecutor;
  private approval: ApprovalInterface;
  private requests: Map<string, SudoRequest> = new Map();
  private pendingCount = 0;

  constructor(config: Partial<Config>, approval: ApprovalInterface) {
    this.config = ConfigSchema.parse(config);
    this.logger = new AuditLogger(this.config.log_file);
    this.executor = new SudoExecutor();
    this.approval = approval;

    this.logger.logMessage("MCP Sudo Server initialized");
  }

  /**
   * Get server information
   */
  getServerInfo() {
    return {
      name: "mcp-sudo-server",
      version: "1.0.0",
      description: "MCP server for sudo command execution with human approval",
    };
  }

  /**
   * Get available tools
   */
  getTools() {
    return [
      {
        name: "sudo_request",
        description:
          "Request execution of a command with sudo privileges. Requires human approval before execution.",
        inputSchema: {
          type: "object",
          properties: {
            command: {
              type: "string",
              description:
                "The command to execute with sudo (without 'sudo' prefix)",
            },
            working_dir: {
              type: "string",
              description:
                "Working directory for command execution (default: current directory)",
            },
            reason: {
              type: "string",
              description:
                "Explanation of why this command needs to run with sudo (shown to human operator)",
            },
            timeout: {
              type: "number",
              description:
                "Execution timeout in seconds (default: 300, max: 3600)",
            },
          },
          required: ["command", "reason"],
        },
      },
      {
        name: "sudo_status",
        description: "Check the status of a pending or completed sudo request",
        inputSchema: {
          type: "object",
          properties: {
            request_id: {
              type: "string",
              description: "The request ID to check",
            },
          },
          required: ["request_id"],
        },
      },
      {
        name: "sudo_history",
        description: "View recent sudo request history",
        inputSchema: {
          type: "object",
          properties: {
            limit: {
              type: "number",
              description: "Maximum number of entries to return (default: 10)",
            },
            include_output: {
              type: "boolean",
              description:
                "Whether to include stdout/stderr in results (default: false)",
            },
          },
        },
      },
    ];
  }

  /**
   * Handle tool calls
   */
  async handleToolCall(
    name: string,
    args: Record<string, unknown>
  ): Promise<{
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  }> {
    try {
      switch (name) {
        case "sudo_request":
          return await this.handleSudoRequest(args);
        case "sudo_status":
          return this.handleSudoStatus(args);
        case "sudo_history":
          return this.handleSudoHistory(args);
        default:
          return {
            content: [{ type: "text", text: `Unknown tool: ${name}` }],
            isError: true,
          };
      }
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Unknown error occurred";
      return {
        content: [{ type: "text", text: `Error: ${message}` }],
        isError: true,
      };
    }
  }

  /**
   * Handle sudo_request tool
   */
  private async handleSudoRequest(args: Record<string, unknown>): Promise<{
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  }> {
    // Validate input
    const input = SudoRequestInputSchema.parse(args);

    // Check concurrent request limit
    if (this.pendingCount >= this.config.max_concurrent_requests) {
      return {
        content: [
          {
            type: "text",
            text: "Too many pending requests. Please wait for existing requests to complete.",
          },
        ],
        isError: true,
      };
    }

    // Validate command against blocklist
    const validation = this.executor.validateCommand(
      input.command,
      this.config.blocked_commands,
      this.config.blocked_patterns
    );

    if (!validation.valid) {
      return {
        content: [
          {
            type: "text",
            text: `Command blocked: ${validation.reason}`,
          },
        ],
        isError: true,
      };
    }

    // Create request
    const request: SudoRequest = {
      request_id: randomUUID().slice(0, 8),
      command: input.command,
      working_dir: input.working_dir || process.cwd(),
      reason: input.reason,
      timeout: input.timeout,
      status: "pending",
      created_at: new Date(),
    };

    this.requests.set(request.request_id, request);
    this.pendingCount++;

    try {
      // Request approval from human
      const approvalResult = await this.approval.requestApproval(request);

      if (!approvalResult.approved) {
        request.status = "denied";
        request.completed_at = new Date();
        request.error = approvalResult.deny_reason || "User denied";
        this.logger.log(request);
        this.pendingCount--;

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  request_id: request.request_id,
                  status: "denied",
                  reason: request.error,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      // Use edited command if provided
      if (approvalResult.edited_command) {
        request.executed_command = approvalResult.edited_command;
      } else {
        request.executed_command = request.command;
      }

      // Execute the command
      request.status = "executing";

      const result = await this.executor.execute(
        request.executed_command,
        request.working_dir,
        request.timeout
      );

      // Update request with results
      request.status = result.timed_out ? "timeout" : "completed";
      request.completed_at = new Date();
      request.exit_code = result.exit_code;
      request.stdout = result.stdout;
      request.stderr = result.stderr;

      if (result.timed_out) {
        request.error = "Command execution timed out";
      }

      // Log the completed request
      this.logger.log(request);

      // Display output to human operator
      this.approval.displayOutput(request);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                request_id: request.request_id,
                status: request.status,
                exit_code: request.exit_code,
                stdout: request.stdout,
                stderr: request.stderr,
                executed_command:
                  request.executed_command !== request.command
                    ? request.executed_command
                    : undefined,
              },
              null,
              2
            ),
          },
        ],
      };
    } finally {
      this.pendingCount--;
    }
  }

  /**
   * Handle sudo_status tool
   */
  private handleSudoStatus(args: Record<string, unknown>): {
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  } {
    const input = SudoStatusInputSchema.parse(args);
    const request = this.requests.get(input.request_id);

    if (!request) {
      return {
        content: [
          {
            type: "text",
            text: `Request not found: ${input.request_id}`,
          },
        ],
        isError: true,
      };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              request_id: request.request_id,
              status: request.status,
              command: request.command,
              working_dir: request.working_dir,
              reason: request.reason,
              created_at: request.created_at.toISOString(),
              completed_at: request.completed_at?.toISOString(),
              exit_code: request.exit_code,
              stdout: request.stdout,
              stderr: request.stderr,
              error: request.error,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  /**
   * Handle sudo_history tool
   */
  private handleSudoHistory(args: Record<string, unknown>): {
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  } {
    const input = SudoHistoryInputSchema.parse(args);

    // Get from in-memory requests
    const requests = Array.from(this.requests.values())
      .sort(
        (a, b) => b.created_at.getTime() - a.created_at.getTime()
      )
      .slice(0, input.limit)
      .map((req) => ({
        request_id: req.request_id,
        command: req.command,
        status: req.status,
        created_at: req.created_at.toISOString(),
        completed_at: req.completed_at?.toISOString(),
        exit_code: req.exit_code,
        ...(input.include_output
          ? { stdout: req.stdout, stderr: req.stderr }
          : {}),
      }));

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ requests }, null, 2),
        },
      ],
    };
  }

  /**
   * Clean up resources
   */
  cleanup(): void {
    this.approval.cleanup();
    this.logger.logMessage("MCP Sudo Server shutting down");
  }
}
