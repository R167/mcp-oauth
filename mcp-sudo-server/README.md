# MCP Sudo Server

An MCP (Model Context Protocol) server that allows Claude Code to execute commands requiring elevated privileges (sudo), with explicit human approval.

## Security Model

This server is designed with security as the primary concern:

1. **The MCP server runs as a regular user** - never as root
2. **All sudo commands require explicit human approval** before execution
3. **Commands are shown verbatim** to the human operator
4. **All requests are audit logged** with timestamps
5. **Blocked command patterns** prevent obviously dangerous operations

## Installation

```bash
cd mcp-sudo-server
pnpm install
pnpm build
```

## Quick Start

### 1. Add to Claude Code Configuration

Add to your `~/.claude/mcp.json` or project `.claude/mcp.json`:

```json
{
  "mcpServers": {
    "sudo": {
      "command": "node",
      "args": ["/path/to/mcp-sudo-server/dist/index.js"],
      "env": {
        "MCP_SUDO_MODE": "interactive"
      }
    }
  }
}
```

### 2. Run Claude Code in a Terminal

Since the server needs to display approval prompts, run Claude Code in a terminal:

```bash
claude
```

When Claude needs to run a sudo command, you'll see an approval prompt like:

```
══════════════════════════════════════════════════════════════════════
  SUDO APPROVAL REQUEST #a1b2c3d4
══════════════════════════════════════════════════════════════════════

  Command:  apt install nginx
  Dir:      /home/user/project
  Reason:   Installing nginx web server for local development
  Time:     2024-01-15 14:32:05

──────────────────────────────────────────────────────────────────────
  [y] Approve   [n] Deny   [e] Edit command   [v] View full command
──────────────────────────────────────────────────────────────────────

  Decision [y/n/e/v]:
```

## Approval Modes

### Interactive (Default)

Approval prompts appear in the same terminal where the MCP server runs.

```bash
MCP_SUDO_MODE=interactive node dist/index.js
```

### tmux

Creates a separate tmux pane for approvals. Useful when running Claude Code in one pane and wanting approvals in another.

```bash
MCP_SUDO_MODE=tmux node dist/index.js
```

The server will create or attach to a tmux session named `mcp-sudo`.

### File-based

For headless environments. Requests are written to files, and you approve by writing response files.

```bash
MCP_SUDO_MODE=file node dist/index.js
```

Requests appear in `/tmp/mcp-sudo-approvals/`. To approve:
```bash
echo "approve" > /tmp/mcp-sudo-approvals/<request-id>.response
```

## Configuration

Create `~/.mcp-sudo/config.json`:

```json
{
  "approval_timeout": 300,
  "approval_mode": "interactive",
  "log_file": "~/.mcp-sudo/audit.log",
  "blocked_commands": [
    "rm -rf /",
    "rm -rf /*",
    "dd if=/dev/zero of=/dev/sd",
    "mkfs"
  ],
  "blocked_patterns": [
    "rm\\s+-rf\\s+/[^\\s]*$",
    "curl.*\\|.*sh",
    "wget.*\\|.*sh"
  ],
  "require_reason": true,
  "max_concurrent_requests": 5
}
```

## Tools

### sudo_request

Request execution of a command with sudo privileges.

**Parameters:**
- `command` (required): The command to execute (without 'sudo' prefix)
- `reason` (required): Why this command needs to run (shown to operator)
- `working_dir` (optional): Working directory (default: current)
- `timeout` (optional): Execution timeout in seconds (default: 300)

**Example usage by Claude:**
```
I need to install nginx for the web server setup.

[Uses sudo_request tool with:
  command: "apt install -y nginx"
  reason: "Installing nginx web server as requested for the project setup"]
```

### sudo_status

Check the status of a pending or completed request.

**Parameters:**
- `request_id` (required): The request ID to check

### sudo_history

View recent sudo request history.

**Parameters:**
- `limit` (optional): Max entries to return (default: 10)
- `include_output` (optional): Include stdout/stderr (default: false)

## Integration with Claude Code's Permission System

This server complements Claude Code's built-in permission system:

1. **Claude's permission system** controls whether Claude *attempts* to use sudo
2. **This MCP server** provides the actual human approval gate

You can configure Claude's permissions to allow the `sudo_request` tool, knowing that every actual sudo execution still requires explicit human approval.

## Use Cases

### Development Environment Setup

When Claude needs to install system packages:
```
Claude: "I'll install the required dependencies for your project."
[Uses sudo_request: apt install build-essential libssl-dev]
You: [See the command, verify it's safe, press 'y']
```

### System Configuration

When Claude needs to modify system files:
```
Claude: "I'll configure nginx for your application."
[Uses sudo_request: cp nginx.conf /etc/nginx/sites-available/app.conf]
You: [Review the command, optionally edit it, then approve]
```

### Service Management

When Claude needs to manage services:
```
Claude: "I'll restart the database service to apply the changes."
[Uses sudo_request: systemctl restart postgresql]
You: [Approve after verifying this is expected]
```

## Audit Logging

All requests are logged to `~/.mcp-sudo/audit.log`:

```json
{"timestamp":"2024-01-15T14:32:05.123Z","request_id":"a1b2c3d4","command":"apt install nginx","working_dir":"/home/user","reason":"Installing web server","status":"completed","exit_code":0}
```

## Security Recommendations

1. **Review every command** - Don't auto-approve
2. **Use the edit feature** - Modify commands if they seem too broad
3. **Configure blocked patterns** - Add patterns for commands that should never run
4. **Review audit logs** - Periodically check what was approved
5. **Use restrictive sudoers** - Limit what sudo can do on your system
6. **Run in isolated environments** - Consider using containers for risky operations

## Troubleshooting

### "sudo: a password is required"

The server uses `sudo` without `-n` flag, so your sudo configuration should allow the commands. Options:
- Enter your password when sudo prompts (stdin is passed through)
- Configure sudoers to allow specific commands without password
- Use NOPASSWD in sudoers (less secure)

### Approval prompts not showing

- Ensure you're running in a terminal (not headless)
- Check that stderr is not redirected
- Try `--mode=file` for debugging

### tmux mode not working

- Install tmux: `sudo apt install tmux`
- Check if session exists: `tmux ls`
- Manually create session: `tmux new-session -d -s mcp-sudo`

## License

MIT
