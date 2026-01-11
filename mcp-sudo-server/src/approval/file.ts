import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { execSync } from "node:child_process";
import type { ApprovalInterface } from "./interface.js";
import type { ApprovalResult, SudoRequest } from "../types.js";

const APPROVAL_DIR = path.join(os.tmpdir(), "mcp-sudo-approvals");

/**
 * File-based approval interface for headless environments
 * Approval requests are written to files
 * Users approve by writing to response files or using a CLI command
 *
 * Workflow:
 * 1. Request written to /tmp/mcp-sudo-approvals/<id>.request
 * 2. Desktop notification sent (if available)
 * 3. User writes response to /tmp/mcp-sudo-approvals/<id>.response
 *    - Contents: "approve" or "deny" or "approve <edited-command>"
 * 4. Server reads response and proceeds
 */
export class FileApproval implements ApprovalInterface {
  constructor() {
    this.ensureApprovalDir();
  }

  private ensureApprovalDir(): void {
    if (!fs.existsSync(APPROVAL_DIR)) {
      fs.mkdirSync(APPROVAL_DIR, { recursive: true, mode: 0o700 });
    }
  }

  async requestApproval(request: SudoRequest): Promise<ApprovalResult> {
    const requestFile = path.join(
      APPROVAL_DIR,
      `${request.request_id}.request`
    );
    const responseFile = path.join(
      APPROVAL_DIR,
      `${request.request_id}.response`
    );

    // Write request to file
    const requestData = {
      request_id: request.request_id,
      command: request.command,
      working_dir: request.working_dir,
      reason: request.reason,
      timeout: request.timeout,
      created_at: request.created_at.toISOString(),
      instructions: [
        `To approve: echo 'approve' > ${responseFile}`,
        `To approve with edit: echo 'approve <new-command>' > ${responseFile}`,
        `To deny: echo 'deny [reason]' > ${responseFile}`,
      ],
    };
    fs.writeFileSync(requestFile, JSON.stringify(requestData, null, 2), {
      mode: 0o600,
    });

    // Try to send desktop notification
    this.sendNotification(request);

    // Log to stderr for visibility
    this.log(`\n[SUDO REQUEST] ${request.request_id}`);
    this.log(`  Command: ${request.command}`);
    this.log(`  Dir: ${request.working_dir}`);
    this.log(`  Reason: ${request.reason}`);
    this.log(`  Request file: ${requestFile}`);
    this.log(`  Response file: ${responseFile}`);
    this.log(`  To approve: echo 'approve' > ${responseFile}`);
    this.log(`  To deny: echo 'deny' > ${responseFile}\n`);

    // Wait for response
    return this.waitForResponse(
      responseFile,
      request.timeout,
      request.request_id
    );
  }

  private sendNotification(request: SudoRequest): void {
    const title = "MCP Sudo Request";
    const message = `Command: ${request.command.slice(0, 50)}${request.command.length > 50 ? "..." : ""}`;

    // Try different notification methods
    const notifiers = [
      // Linux (notify-send)
      () =>
        execSync(`notify-send "${title}" "${message}"`, {
          stdio: "pipe",
          timeout: 2000,
        }),
      // macOS (osascript)
      () =>
        execSync(
          `osascript -e 'display notification "${message}" with title "${title}"'`,
          { stdio: "pipe", timeout: 2000 }
        ),
      // WSL -> Windows toast (via PowerShell)
      () =>
        execSync(
          `powershell.exe -Command "New-BurntToastNotification -Text '${title}', '${message}'"`,
          { stdio: "pipe", timeout: 2000 }
        ),
    ];

    for (const notifier of notifiers) {
      try {
        notifier();
        return; // Success, exit
      } catch {
        // Try next notifier
      }
    }
    // No notification method worked, that's fine
  }

  private async waitForResponse(
    responseFile: string,
    timeoutSeconds: number,
    requestId: string
  ): Promise<ApprovalResult> {
    const startTime = Date.now();
    const timeoutMs = timeoutSeconds * 1000;

    while (Date.now() - startTime < timeoutMs) {
      if (fs.existsSync(responseFile)) {
        try {
          const content = fs.readFileSync(responseFile, "utf-8").trim();
          const result = this.parseResponse(content);
          // Clean up files
          this.cleanupRequestFiles(requestId);
          return result;
        } catch {
          // File exists but not readable yet
        }
      }
      await this.sleep(500);
    }

    // Timeout - clean up and return denied
    this.cleanupRequestFiles(requestId);
    return { approved: false, deny_reason: "Timeout" };
  }

  private parseResponse(content: string): ApprovalResult {
    const lowerContent = content.toLowerCase();

    if (lowerContent.startsWith("approve")) {
      // Check for edited command
      const match = content.match(/^approve\s+(.+)$/i);
      if (match && match[1]) {
        return { approved: true, edited_command: match[1].trim() };
      }
      return { approved: true };
    }

    if (lowerContent.startsWith("deny")) {
      // Check for reason
      const match = content.match(/^deny\s*(.*)$/i);
      const reason = match && match[1] ? match[1].trim() : "User denied";
      return { approved: false, deny_reason: reason };
    }

    // Try JSON format
    try {
      return JSON.parse(content) as ApprovalResult;
    } catch {
      // Invalid response
      return { approved: false, deny_reason: "Invalid response format" };
    }
  }

  displayOutput(request: SudoRequest): void {
    // Write output to a file for reference
    const outputFile = path.join(
      APPROVAL_DIR,
      `${request.request_id}.output`
    );
    const outputData = {
      request_id: request.request_id,
      exit_code: request.exit_code,
      stdout: request.stdout,
      stderr: request.stderr,
      completed_at: request.completed_at?.toISOString(),
    };
    fs.writeFileSync(outputFile, JSON.stringify(outputData, null, 2), {
      mode: 0o600,
    });

    this.log(`\n[EXECUTION COMPLETE] ${request.request_id}`);
    this.log(`  Exit code: ${request.exit_code}`);
    this.log(`  Output file: ${outputFile}\n`);
  }

  cleanup(): void {
    // Clean up all files in approval directory
    if (fs.existsSync(APPROVAL_DIR)) {
      const files = fs.readdirSync(APPROVAL_DIR);
      for (const file of files) {
        try {
          fs.unlinkSync(path.join(APPROVAL_DIR, file));
        } catch {
          // Ignore
        }
      }
    }
  }

  private cleanupRequestFiles(requestId: string): void {
    const files = [`${requestId}.request`, `${requestId}.response`];
    for (const file of files) {
      try {
        fs.unlinkSync(path.join(APPROVAL_DIR, file));
      } catch {
        // Ignore
      }
    }
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  private log(message: string): void {
    process.stderr.write(message + "\n");
  }
}
