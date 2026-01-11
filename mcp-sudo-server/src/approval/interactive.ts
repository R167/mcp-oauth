import * as readline from "node:readline";
import type { ApprovalInterface } from "./interface.js";
import type { ApprovalResult, SudoRequest } from "../types.js";

/**
 * Interactive terminal-based approval interface
 * Shows approval prompts directly in the terminal where the MCP server runs
 */
export class InteractiveApproval implements ApprovalInterface {
  private rl: readline.Interface | null = null;

  private getReadline(): readline.Interface {
    if (!this.rl) {
      this.rl = readline.createInterface({
        input: process.stdin,
        output: process.stderr, // Use stderr to not interfere with MCP protocol on stdout
        terminal: true,
      });
    }
    return this.rl;
  }

  async requestApproval(request: SudoRequest): Promise<ApprovalResult> {
    const rl = this.getReadline();

    return new Promise((resolve) => {
      // Set up timeout
      const timeoutHandle = setTimeout(() => {
        this.writeToStderr("\n\n[TIMEOUT] Approval request timed out - DENIED\n");
        resolve({ approved: false, deny_reason: "Timeout" });
      }, request.timeout * 1000);

      // Display the request
      this.displayRequest(request);

      // Ask for approval
      const askForApproval = () => {
        rl.question(
          "\n  Decision [y/n/e/v]: ",
          (answer) => {
            const input = answer.trim().toLowerCase();

            switch (input) {
              case "y":
              case "yes":
                clearTimeout(timeoutHandle);
                this.writeToStderr("\n  [APPROVED]\n");
                resolve({ approved: true });
                break;

              case "n":
              case "no":
                clearTimeout(timeoutHandle);
                rl.question("  Reason (optional): ", (reason) => {
                  this.writeToStderr("\n  [DENIED]\n");
                  resolve({
                    approved: false,
                    deny_reason: reason || "User denied",
                  });
                });
                break;

              case "e":
              case "edit":
                rl.question(`  New command: `, (newCommand) => {
                  if (newCommand.trim()) {
                    clearTimeout(timeoutHandle);
                    this.writeToStderr(`\n  [APPROVED with edit]\n`);
                    resolve({
                      approved: true,
                      edited_command: newCommand.trim(),
                    });
                  } else {
                    this.writeToStderr("  Empty command, try again.\n");
                    askForApproval();
                  }
                });
                break;

              case "v":
              case "view":
                this.writeToStderr(`\n  Full command:\n  ${request.command}\n`);
                askForApproval();
                break;

              default:
                this.writeToStderr("  Invalid input. Use y/n/e/v\n");
                askForApproval();
            }
          }
        );
      };

      askForApproval();
    });
  }

  displayOutput(request: SudoRequest): void {
    this.writeToStderr("\n");
    this.writeToStderr("═".repeat(70) + "\n");
    this.writeToStderr(`  EXECUTION RESULT #${request.request_id}\n`);
    this.writeToStderr("═".repeat(70) + "\n");

    if (request.exit_code !== undefined) {
      this.writeToStderr(`  Exit code: ${request.exit_code}\n`);
    }

    if (request.stdout) {
      this.writeToStderr("\n  STDOUT:\n");
      this.writeToStderr("  " + "-".repeat(66) + "\n");
      const lines = request.stdout.split("\n");
      for (const line of lines.slice(0, 50)) {
        this.writeToStderr(`  ${line}\n`);
      }
      if (lines.length > 50) {
        this.writeToStderr(`  ... (${lines.length - 50} more lines)\n`);
      }
    }

    if (request.stderr) {
      this.writeToStderr("\n  STDERR:\n");
      this.writeToStderr("  " + "-".repeat(66) + "\n");
      const lines = request.stderr.split("\n");
      for (const line of lines.slice(0, 20)) {
        this.writeToStderr(`  ${line}\n`);
      }
      if (lines.length > 20) {
        this.writeToStderr(`  ... (${lines.length - 20} more lines)\n`);
      }
    }

    this.writeToStderr("═".repeat(70) + "\n\n");
  }

  cleanup(): void {
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
  }

  private displayRequest(request: SudoRequest): void {
    const separator = "═".repeat(70);
    const thinSeparator = "─".repeat(70);

    this.writeToStderr("\n" + separator + "\n");
    this.writeToStderr(`  SUDO APPROVAL REQUEST #${request.request_id}\n`);
    this.writeToStderr(separator + "\n\n");

    // Command (truncated for display)
    const displayCommand =
      request.command.length > 60
        ? request.command.substring(0, 57) + "..."
        : request.command;
    this.writeToStderr(`  Command:  ${displayCommand}\n`);
    this.writeToStderr(`  Dir:      ${request.working_dir}\n`);
    this.writeToStderr(`  Reason:   ${request.reason}\n`);
    this.writeToStderr(`  Time:     ${request.created_at.toISOString()}\n`);
    this.writeToStderr(`  Timeout:  ${request.timeout}s\n`);

    this.writeToStderr("\n" + thinSeparator + "\n");
    this.writeToStderr("  [y] Approve   [n] Deny   [e] Edit command   [v] View full command\n");
    this.writeToStderr(thinSeparator + "\n");
  }

  private writeToStderr(message: string): void {
    process.stderr.write(message);
  }
}
