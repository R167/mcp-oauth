import type { ApprovalResult, SudoRequest } from "../types.js";

/**
 * Abstract interface for approval mechanisms
 * Different implementations can provide interactive terminal, tmux, file-based, etc.
 */
export interface ApprovalInterface {
  /**
   * Request approval for a sudo command
   * @param request The sudo request to approve
   * @returns Approval result with optional edited command
   */
  requestApproval(request: SudoRequest): Promise<ApprovalResult>;

  /**
   * Display output from an executed command
   * @param request The request that was executed
   */
  displayOutput(request: SudoRequest): void;

  /**
   * Clean up resources
   */
  cleanup(): void;
}

/**
 * Factory for creating approval interfaces
 */
export function createApprovalInterface(
  mode: "interactive" | "tmux" | "file"
): ApprovalInterface {
  switch (mode) {
    case "interactive":
      // Dynamic import to avoid loading readline in non-interactive modes
      const { InteractiveApproval } = require("./interactive.js");
      return new InteractiveApproval();
    case "tmux":
      const { TmuxApproval } = require("./tmux.js");
      return new TmuxApproval();
    case "file":
      const { FileApproval } = require("./file.js");
      return new FileApproval();
    default:
      throw new Error(`Unknown approval mode: ${mode}`);
  }
}
