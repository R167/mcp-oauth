import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import type { AuditLogEntry, SudoRequest } from "../types.js";

export class AuditLogger {
  private logFile: string;

  constructor(logFile: string) {
    // Expand ~ to home directory
    this.logFile = logFile.replace(/^~/, os.homedir());

    // Ensure directory exists
    const dir = path.dirname(this.logFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    // Ensure file exists with restricted permissions
    if (!fs.existsSync(this.logFile)) {
      fs.writeFileSync(this.logFile, "", { mode: 0o600 });
    }
  }

  log(request: SudoRequest): void {
    const entry: AuditLogEntry = {
      timestamp: new Date().toISOString(),
      request_id: request.request_id,
      command: request.command,
      working_dir: request.working_dir,
      reason: request.reason,
      status: request.status,
      executed_command: request.executed_command,
      exit_code: request.exit_code,
      error: request.error,
    };

    const line = JSON.stringify(entry) + "\n";
    fs.appendFileSync(this.logFile, line);
  }

  logMessage(message: string): void {
    const timestamp = new Date().toISOString();
    const line = `${timestamp} [INFO] ${message}\n`;
    fs.appendFileSync(this.logFile, line);
  }

  logError(error: string): void {
    const timestamp = new Date().toISOString();
    const line = `${timestamp} [ERROR] ${error}\n`;
    fs.appendFileSync(this.logFile, line);
  }

  getRecentLogs(limit: number = 100): AuditLogEntry[] {
    if (!fs.existsSync(this.logFile)) {
      return [];
    }

    const content = fs.readFileSync(this.logFile, "utf-8");
    const lines = content.trim().split("\n").filter(Boolean);

    const entries: AuditLogEntry[] = [];
    for (const line of lines.slice(-limit)) {
      try {
        // Only parse JSON lines (audit entries)
        if (line.startsWith("{")) {
          entries.push(JSON.parse(line));
        }
      } catch {
        // Skip non-JSON lines
      }
    }

    return entries;
  }
}
