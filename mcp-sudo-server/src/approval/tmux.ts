import { spawn, execSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import type { ApprovalInterface } from "./interface.js";
import type { ApprovalResult, SudoRequest } from "../types.js";

const TMUX_SESSION = "mcp-sudo";
const APPROVAL_DIR = path.join(os.tmpdir(), "mcp-sudo-approvals");

/**
 * tmux-based approval interface
 * Creates a separate tmux pane for approval prompts
 * The operator can approve/deny commands from the tmux pane while
 * Claude Code continues to communicate with the MCP server
 */
export class TmuxApproval implements ApprovalInterface {
  private initialized = false;

  constructor() {
    this.ensureApprovalDir();
  }

  private ensureApprovalDir(): void {
    if (!fs.existsSync(APPROVAL_DIR)) {
      fs.mkdirSync(APPROVAL_DIR, { recursive: true, mode: 0o700 });
    }
  }

  private isTmuxAvailable(): boolean {
    try {
      execSync("which tmux", { stdio: "pipe" });
      return true;
    } catch {
      return false;
    }
  }

  private isTmuxSessionActive(): boolean {
    try {
      execSync(`tmux has-session -t ${TMUX_SESSION} 2>/dev/null`, {
        stdio: "pipe",
      });
      return true;
    } catch {
      return false;
    }
  }

  private initializeTmux(): void {
    if (this.initialized) return;

    if (!this.isTmuxAvailable()) {
      throw new Error(
        "tmux is not available. Install tmux or use interactive mode."
      );
    }

    if (!this.isTmuxSessionActive()) {
      // Create a new tmux session in detached mode
      execSync(
        `tmux new-session -d -s ${TMUX_SESSION} -n approvals 'echo "MCP Sudo Approval Interface"; echo "Waiting for requests..."; tail -f /dev/null'`,
        { stdio: "pipe" }
      );
      this.log("Created tmux session: " + TMUX_SESSION);
    }

    this.initialized = true;
  }

  async requestApproval(request: SudoRequest): Promise<ApprovalResult> {
    this.initializeTmux();

    const requestFile = path.join(APPROVAL_DIR, `${request.request_id}.request`);
    const responseFile = path.join(APPROVAL_DIR, `${request.request_id}.response`);

    // Write request to file
    const requestData = {
      request_id: request.request_id,
      command: request.command,
      working_dir: request.working_dir,
      reason: request.reason,
      timeout: request.timeout,
      created_at: request.created_at.toISOString(),
    };
    fs.writeFileSync(requestFile, JSON.stringify(requestData, null, 2), {
      mode: 0o600,
    });

    // Send notification to tmux pane
    const approvalScript = this.generateApprovalScript(request, responseFile);
    const scriptFile = path.join(APPROVAL_DIR, `${request.request_id}.sh`);
    fs.writeFileSync(scriptFile, approvalScript, { mode: 0o700 });

    // Run the approval script in the tmux session
    try {
      execSync(`tmux send-keys -t ${TMUX_SESSION} 'bash ${scriptFile}' Enter`, {
        stdio: "pipe",
      });
    } catch (error) {
      this.cleanup();
      throw new Error(`Failed to send to tmux: ${error}`);
    }

    // Wait for response with timeout
    return this.waitForResponse(responseFile, request.timeout, request.request_id);
  }

  private generateApprovalScript(
    request: SudoRequest,
    responseFile: string
  ): string {
    const escapedCommand = request.command.replace(/'/g, "'\\''");
    const escapedReason = request.reason.replace(/'/g, "'\\''");
    const escapedWorkingDir = request.working_dir.replace(/'/g, "'\\''");

    return `#!/bin/bash
clear
echo ""
echo "════════════════════════════════════════════════════════════════════════"
echo "  SUDO APPROVAL REQUEST #${request.request_id}"
echo "════════════════════════════════════════════════════════════════════════"
echo ""
echo "  Command:  ${escapedCommand.length > 60 ? escapedCommand.substring(0, 57) + "..." : escapedCommand}"
echo "  Dir:      ${escapedWorkingDir}"
echo "  Reason:   ${escapedReason}"
echo "  Time:     ${request.created_at.toISOString()}"
echo "  Timeout:  ${request.timeout}s"
echo ""
echo "────────────────────────────────────────────────────────────────────────"
echo ""

# Show full command if it was truncated
if [ ${escapedCommand.length} -gt 60 ]; then
  echo "  Full command:"
  echo "  ${escapedCommand}"
  echo ""
fi

read -p "  Approve? [y/n/e=edit]: " DECISION

case "$DECISION" in
  y|Y|yes|YES)
    echo '{"approved": true}' > '${responseFile}'
    echo ""
    echo "  [APPROVED]"
    ;;
  n|N|no|NO)
    read -p "  Reason (optional): " DENY_REASON
    echo "{\\"approved\\": false, \\"deny_reason\\": \\"$DENY_REASON\\"}" > '${responseFile}'
    echo ""
    echo "  [DENIED]"
    ;;
  e|E|edit|EDIT)
    echo "  Current command: ${escapedCommand}"
    read -p "  New command: " NEW_CMD
    if [ -n "$NEW_CMD" ]; then
      echo "{\\"approved\\": true, \\"edited_command\\": \\"$NEW_CMD\\"}" > '${responseFile}'
      echo ""
      echo "  [APPROVED with edit]"
    else
      echo '{"approved": false, "deny_reason": "Empty edited command"}' > '${responseFile}'
      echo ""
      echo "  [DENIED - empty command]"
    fi
    ;;
  *)
    echo '{"approved": false, "deny_reason": "Invalid input"}' > '${responseFile}'
    echo ""
    echo "  [DENIED - invalid input]"
    ;;
esac

echo ""
echo "════════════════════════════════════════════════════════════════════════"
echo ""
`;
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
          const content = fs.readFileSync(responseFile, "utf-8");
          const result = JSON.parse(content) as ApprovalResult;
          // Clean up files
          this.cleanupRequestFiles(requestId);
          return result;
        } catch {
          // File exists but not ready yet, continue waiting
        }
      }
      await this.sleep(500);
    }

    // Timeout - clean up and return denied
    this.cleanupRequestFiles(requestId);
    return { approved: false, deny_reason: "Timeout" };
  }

  displayOutput(request: SudoRequest): void {
    if (!this.initialized || !this.isTmuxSessionActive()) {
      return;
    }

    const outputScript = `
echo ""
echo "════════════════════════════════════════════════════════════════════════"
echo "  EXECUTION RESULT #${request.request_id}"
echo "════════════════════════════════════════════════════════════════════════"
echo "  Exit code: ${request.exit_code ?? "N/A"}"
${
  request.stdout
    ? `echo ""
echo "  STDOUT:"
echo "  ------------------------------------------------------------------------"
cat << 'STDOUT_EOF'
${request.stdout.slice(0, 2000)}
STDOUT_EOF`
    : ""
}
${
  request.stderr
    ? `echo ""
echo "  STDERR:"
echo "  ------------------------------------------------------------------------"
cat << 'STDERR_EOF'
${request.stderr.slice(0, 1000)}
STDERR_EOF`
    : ""
}
echo ""
echo "════════════════════════════════════════════════════════════════════════"
echo ""
`;

    const scriptFile = path.join(
      APPROVAL_DIR,
      `${request.request_id}_output.sh`
    );
    fs.writeFileSync(scriptFile, outputScript, { mode: 0o700 });

    try {
      execSync(`tmux send-keys -t ${TMUX_SESSION} 'bash ${scriptFile}' Enter`, {
        stdio: "pipe",
      });
    } catch {
      // Ignore errors when displaying output
    }

    // Clean up script file after a delay
    setTimeout(() => {
      try {
        fs.unlinkSync(scriptFile);
      } catch {
        // Ignore
      }
    }, 5000);
  }

  cleanup(): void {
    // Clean up any pending request files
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
    const files = [
      `${requestId}.request`,
      `${requestId}.response`,
      `${requestId}.sh`,
    ];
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
    process.stderr.write(`[tmux] ${message}\n`);
  }
}
