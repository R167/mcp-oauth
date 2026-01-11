# MCP Sudo Approval Tool - Design Document

## Overview

This MCP server provides Claude Code with the ability to execute commands requiring elevated privileges (sudo), with explicit human approval. The design prioritizes security through privilege separation, explicit approval workflows, and audit logging.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              User's System                                   │
│                                                                             │
│  ┌──────────────┐         ┌─────────────────────────────────────────────┐  │
│  │              │         │           MCP Sudo Server                    │  │
│  │  Claude Code │◄──MCP──►│  ┌─────────────────────────────────────┐    │  │
│  │              │  stdio  │  │  Runs as regular user                │    │  │
│  │              │         │  │                                       │    │  │
│  └──────────────┘         │  │  Tools:                               │    │  │
│                           │  │  - sudo_request (approval required)   │    │  │
│                           │  │  - sudo_status                        │    │  │
│                           │  │  - sudo_history                       │    │  │
│                           │  └──────────────────┬────────────────────┘    │  │
│                           │                     │                          │  │
│                           │                     ▼                          │  │
│                           │  ┌─────────────────────────────────────┐      │  │
│                           │  │  Approval Interface                  │      │  │
│  ┌──────────────┐         │  │  (tmux pane / separate terminal)     │      │  │
│  │   Human      │◄────────│  │                                       │      │  │
│  │  Operator    │────────►│  │  Shows: Command, Working Dir, Reason │      │  │
│  │  (approval)  │         │  │  Actions: [y]es / [n]o / [e]dit      │      │  │
│  └──────────────┘         │  └──────────────────┬────────────────────┘      │  │
│                           │                     │                          │  │
│                           │                     ▼ (if approved)            │  │
│                           │  ┌─────────────────────────────────────┐      │  │
│                           │  │  Executor (spawns sudo)              │      │  │
│                           │  │  - Drops to user after sudo          │      │  │
│                           │  │  - Streams output to both interfaces │      │  │
│                           │  └─────────────────────────────────────┘      │  │
│                           └─────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Security Model

### Principle of Least Privilege

1. **MCP Server Process**: Runs as regular user, never as root
2. **Sudo Invocation**: Only occurs after explicit human approval
3. **Command Isolation**: Each command runs in a new subprocess
4. **No Persistent Elevation**: Server never maintains root privileges

### Approval Requirements

- **All sudo commands require explicit approval** - no auto-approve by default
- **Commands shown verbatim** - operator sees exactly what will run
- **Working directory displayed** - context for relative paths
- **Reason/justification shown** - Claude provides context for the request
- **Edit capability** - operator can modify command before approval

### Audit Trail

- All requests logged with timestamp, command, approval status
- Output captured and logged
- Log file permissions restricted to user only

## MCP Tools

### 1. `sudo_request`

Request execution of a command with sudo privileges.

**Parameters:**
```typescript
{
  command: string;       // The command to execute (without 'sudo' prefix)
  working_dir?: string;  // Working directory (default: current)
  reason: string;        // Why this command needs to run (shown to operator)
  timeout?: number;      // Execution timeout in seconds (default: 300)
}
```

**Returns:**
```typescript
{
  request_id: string;    // Unique ID for tracking
  status: "approved" | "denied" | "timeout" | "error";
  exit_code?: number;    // If executed
  stdout?: string;       // Command output
  stderr?: string;       // Command errors
  executed_command?: string; // Actual command run (may differ if edited)
}
```

**Behavior:**
1. Validates command against blocklist (optional safety net)
2. Sends approval request to human operator
3. Waits for approval with configurable timeout
4. If approved, executes with sudo
5. Captures and returns output

### 2. `sudo_status`

Check status of a pending or completed request.

**Parameters:**
```typescript
{
  request_id: string;    // The request ID to check
}
```

**Returns:**
```typescript
{
  request_id: string;
  status: "pending" | "approved" | "denied" | "executing" | "completed" | "timeout";
  created_at: string;
  completed_at?: string;
  exit_code?: number;
  stdout?: string;
  stderr?: string;
}
```

### 3. `sudo_history`

View recent sudo request history.

**Parameters:**
```typescript
{
  limit?: number;        // Max entries to return (default: 10)
  include_output?: boolean; // Include stdout/stderr (default: false)
}
```

**Returns:**
```typescript
{
  requests: Array<{
    request_id: string;
    command: string;
    status: string;
    created_at: string;
    exit_code?: number;
  }>;
}
```

## Approval Interface Options

### Option 1: Interactive Terminal (Default)

The MCP server runs in a terminal that shows approval prompts:

```
════════════════════════════════════════════════════════════════════
  SUDO APPROVAL REQUEST #a1b2c3d4
════════════════════════════════════════════════════════════════════

  Command:  apt install nginx
  Dir:      /home/user/project
  Reason:   Installing nginx web server for local development
  Time:     2024-01-15 14:32:05

  [y] Approve   [n] Deny   [e] Edit command   [v] View full command

  Waiting for approval (timeout in 300s)...
════════════════════════════════════════════════════════════════════
```

### Option 2: tmux Integration

Run approval interface in a separate tmux pane:

```bash
# Terminal 1: Start MCP server for Claude Code
./mcp-sudo-server --approval-mode=tmux

# The server creates/attaches to tmux session "mcp-sudo"
# Approval pane shows requests automatically
```

### Option 3: Notification + File-based

For headless scenarios:
- Desktop notification sent for each request
- Approval via command: `mcp-sudo-approve <request-id>`
- Or via file: `echo "approve" > /tmp/mcp-sudo/<request-id>.response`

## Configuration

```json
{
  "approval_timeout": 300,
  "approval_mode": "interactive",
  "log_file": "~/.mcp-sudo/audit.log",
  "allowed_commands": [],
  "blocked_commands": [
    "rm -rf /",
    "dd if=",
    "mkfs",
    "> /dev/sd"
  ],
  "blocked_patterns": [
    ".*\\|.*sh$",
    ".*&&.*rm.*-rf.*"
  ],
  "require_reason": true,
  "max_concurrent_requests": 5
}
```

## Integration with Claude Code

### MCP Server Configuration

Add to Claude Code's MCP configuration:

```json
{
  "mcpServers": {
    "sudo": {
      "command": "node",
      "args": ["/path/to/mcp-sudo-server/dist/index.js"],
      "env": {
        "MCP_SUDO_CONFIG": "/path/to/config.json"
      }
    }
  }
}
```

### Usage Pattern

Claude Code workflow:
1. Claude determines a sudo command is needed
2. Claude calls `sudo_request` tool with command and reason
3. Human sees request in approval interface
4. Human approves/denies
5. If approved, command executes
6. Output returned to Claude for processing

### Leveraging Claude's Permission System

Claude Code already has a permission system. The MCP server complements this:
- Claude's system handles whether to **attempt** a sudo request
- MCP server handles the **actual approval** from a human
- This provides defense-in-depth

## Implementation Details

### Process Lifecycle

```
1. MCP Server starts (user privileges)
   │
2. Claude sends tool request
   │
3. Server validates request
   │
4. Server prompts human for approval
   │
5. Human approves
   │
6. Server spawns: sudo <command>
   │   └── Note: User's sudo config determines password requirement
   │
7. Server captures output via pipes
   │
8. Server returns result to Claude
```

### Error Handling

- **Sudo not available**: Return clear error, suggest alternatives
- **Command not found**: Return error before approval prompt
- **Permission denied**: Return error after execution attempt
- **Timeout**: Auto-deny after approval timeout
- **Execution timeout**: Kill process, return partial output

### Output Streaming

For long-running commands:
- Output buffered and returned at completion
- Progress shown to human operator
- Partial output returned on timeout/kill

## Security Considerations

### What This Protects Against

1. **Accidental destructive commands**: Human reviews before execution
2. **Command injection**: Human sees actual command
3. **Privilege escalation loops**: No persistent root access
4. **Audit gaps**: All commands logged

### What This Does NOT Protect Against

1. **Malicious human operator**: They control approval
2. **Compromised sudo credentials**: Normal sudo risks apply
3. **Time-of-check-time-of-use**: Minimal, but possible
4. **Shell expansion attacks**: Command shown post-expansion

### Recommendations

1. Use with restrictive sudo configuration (sudoers)
2. Enable audit logging
3. Run in isolated environment when possible
4. Regular review of audit logs

## File Structure

```
mcp-sudo-server/
├── package.json
├── tsconfig.json
├── src/
│   ├── index.ts           # MCP server entry point
│   ├── server.ts          # MCP protocol implementation
│   ├── tools/
│   │   ├── sudo-request.ts
│   │   ├── sudo-status.ts
│   │   └── sudo-history.ts
│   ├── approval/
│   │   ├── interface.ts   # Approval UI abstraction
│   │   ├── interactive.ts # Terminal-based approval
│   │   └── tmux.ts        # tmux pane integration
│   ├── executor/
│   │   └── sudo.ts        # Command execution
│   ├── logger/
│   │   └── audit.ts       # Audit logging
│   └── types.ts           # TypeScript types
├── config/
│   └── default.json       # Default configuration
└── README.md              # Usage documentation
```

## Future Enhancements

1. **Pattern-based auto-approve**: Pre-approve safe commands (e.g., `apt update`)
2. **Session memory**: Remember approvals for similar commands
3. **Multi-user support**: Different approval flows per user
4. **Remote approval**: Webhook/API for remote approval
5. **Integration tests**: Automated testing with mock sudo
