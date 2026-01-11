import { z } from "zod";

// Request statuses
export type RequestStatus =
  | "pending"
  | "approved"
  | "denied"
  | "executing"
  | "completed"
  | "timeout"
  | "error";

// Sudo request input schema
export const SudoRequestInputSchema = z.object({
  command: z.string().min(1, "Command is required"),
  working_dir: z.string().optional(),
  reason: z.string().min(1, "Reason is required"),
  timeout: z.number().min(1).max(3600).optional().default(300),
});

export type SudoRequestInput = z.infer<typeof SudoRequestInputSchema>;

// Sudo request record
export interface SudoRequest {
  request_id: string;
  command: string;
  working_dir: string;
  reason: string;
  timeout: number;
  status: RequestStatus;
  created_at: Date;
  completed_at?: Date;
  executed_command?: string;
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  error?: string;
}

// Sudo status input schema
export const SudoStatusInputSchema = z.object({
  request_id: z.string().min(1, "Request ID is required"),
});

export type SudoStatusInput = z.infer<typeof SudoStatusInputSchema>;

// Sudo history input schema
export const SudoHistoryInputSchema = z.object({
  limit: z.number().min(1).max(100).optional().default(10),
  include_output: z.boolean().optional().default(false),
});

export type SudoHistoryInput = z.infer<typeof SudoHistoryInputSchema>;

// Configuration schema
export const ConfigSchema = z.object({
  approval_timeout: z.number().default(300),
  approval_mode: z
    .enum(["interactive", "tmux", "file"])
    .default("interactive"),
  log_file: z.string().default("~/.mcp-sudo/audit.log"),
  blocked_commands: z.array(z.string()).default([]),
  blocked_patterns: z.array(z.string()).default([]),
  require_reason: z.boolean().default(true),
  max_concurrent_requests: z.number().default(5),
});

export type Config = z.infer<typeof ConfigSchema>;

// Approval result
export interface ApprovalResult {
  approved: boolean;
  edited_command?: string;
  deny_reason?: string;
}

// Execution result
export interface ExecutionResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  timed_out: boolean;
}

// Audit log entry
export interface AuditLogEntry {
  timestamp: string;
  request_id: string;
  command: string;
  working_dir: string;
  reason: string;
  status: RequestStatus;
  executed_command?: string;
  exit_code?: number;
  error?: string;
}
