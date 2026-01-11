import { spawn } from "node:child_process";
import type { ExecutionResult } from "../types.js";

export class SudoExecutor {
  /**
   * Execute a command with sudo
   * Note: The MCP server itself runs as regular user.
   * Sudo is invoked as a subprocess, subject to user's sudoers config.
   */
  async execute(
    command: string,
    workingDir: string,
    timeoutSeconds: number
  ): Promise<ExecutionResult> {
    return new Promise((resolve) => {
      const stdout: string[] = [];
      const stderr: string[] = [];
      let timedOut = false;

      // Spawn sudo with the command
      // Using -n (non-interactive) will fail if password is required
      // This is intentional - the approval interface should handle auth
      const child = spawn("sudo", ["--", "sh", "-c", command], {
        cwd: workingDir,
        env: {
          ...process.env,
          // Preserve PATH for finding commands
          PATH: process.env.PATH,
        },
        stdio: ["inherit", "pipe", "pipe"],
      });

      // Set up timeout
      const timeoutHandle = setTimeout(() => {
        timedOut = true;
        child.kill("SIGTERM");
        // Force kill after 5 seconds if still running
        setTimeout(() => {
          if (!child.killed) {
            child.kill("SIGKILL");
          }
        }, 5000);
      }, timeoutSeconds * 1000);

      child.stdout?.on("data", (data: Buffer) => {
        stdout.push(data.toString());
      });

      child.stderr?.on("data", (data: Buffer) => {
        stderr.push(data.toString());
      });

      child.on("close", (code) => {
        clearTimeout(timeoutHandle);
        resolve({
          exit_code: code ?? -1,
          stdout: stdout.join(""),
          stderr: stderr.join(""),
          timed_out: timedOut,
        });
      });

      child.on("error", (err) => {
        clearTimeout(timeoutHandle);
        resolve({
          exit_code: -1,
          stdout: stdout.join(""),
          stderr: `Execution error: ${err.message}`,
          timed_out: false,
        });
      });
    });
  }

  /**
   * Check if sudo is available and potentially usable
   */
  async checkSudoAvailable(): Promise<{ available: boolean; message: string }> {
    return new Promise((resolve) => {
      const child = spawn("sudo", ["-n", "true"], {
        stdio: ["pipe", "pipe", "pipe"],
      });

      child.on("close", (code) => {
        if (code === 0) {
          resolve({
            available: true,
            message: "Sudo available (passwordless for current user)",
          });
        } else {
          // Sudo exists but may require password
          resolve({
            available: true,
            message:
              "Sudo available (may require password authentication)",
          });
        }
      });

      child.on("error", () => {
        resolve({
          available: false,
          message: "Sudo not available on this system",
        });
      });
    });
  }

  /**
   * Validate a command against blocklist patterns
   */
  validateCommand(
    command: string,
    blockedCommands: string[],
    blockedPatterns: string[]
  ): { valid: boolean; reason?: string } {
    // Check exact matches
    for (const blocked of blockedCommands) {
      if (command.includes(blocked)) {
        return {
          valid: false,
          reason: `Command contains blocked string: ${blocked}`,
        };
      }
    }

    // Check pattern matches
    for (const pattern of blockedPatterns) {
      try {
        const regex = new RegExp(pattern, "i");
        if (regex.test(command)) {
          return {
            valid: false,
            reason: `Command matches blocked pattern: ${pattern}`,
          };
        }
      } catch {
        // Invalid regex pattern, skip
      }
    }

    return { valid: true };
  }
}
