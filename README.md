# FortiGate Live Config (VS Code)

Browse and edit a live FortiGate's configuration straight from VS Code.
The extension connects over SSH, fetches the running configuration, and
renders it as a browsable tree in the activity bar. Clicking an entry
opens it as a virtual text file you edit like any other code. Saving
(Ctrl+S / Cmd+S) *stages* your change. The **Apply Changes** button in
the view title generates a minimal CLI script, runs it on the device,
reads the affected sections back, and only reports success once the live
device matches what you edited.

## Features

- Activity-bar tree grouped by top-level `config` path (`system`, `firewall`, `router`, ...)
- Singleton and table blocks are both supported: tables expand into per-entry files
- Virtual file system (`fortigate://` scheme) so Ctrl+S just works
- Staged changes with a running count in the status bar and a tree badge on modified nodes
- Fine-grained CLI diff: only changed `set` / `unset` / `edit` / `delete` lines are sent
- Read-back verification: after apply, each touched section is `show`-n, re-parsed,
  and structurally compared to your expected state. Mismatches are surfaced verbatim.
- Multiple named connection profiles stored in `settings.json`; credentials
  (passwords, private keys, passphrases) are kept in VS Code's `SecretStorage`.
- Interactive CLI terminal: a regular VS Code terminal connected to the device's shell,
  for anything you would otherwise open a separate SSH client for.
- Agent access: AI agents such as Claude Code can read the configuration, run read-only
  diagnostics and stage proposed changes through a local MCP server. Applying stays with you.
- Password and SSH-key authentication. The device's SSH host key is always verified:
  on first connect you confirm its fingerprint, which is then pinned in the profile.

## Requirements

- VS Code 1.90 or later.
- Node.js 18+ and npm, for building from source.
- SSH access to a FortiGate running FortiOS 6.x or newer. The CLI user
  needs at least `super_admin-readonly` for browsing and `super_admin` to
  apply changes.

## Getting started

### Build and run

```bash
npm install
npm run build
```

Then in VS Code press **F5** (Run Extension) to launch an Extension
Development Host with this extension loaded.

### Add a profile

1. Command Palette -> **FortiGate: Add Profile**
2. Fill in host, port (22), username, and choose Password or SSH key auth.
3. Credentials are stored in SecretStorage, not in settings.

For password auth you can leave the password field empty. The profile will be
saved without a stored password and you will be prompted for it on every
**FortiGate: Connect**. The entered password is kept in memory only for the
lifetime of that session (auto-reconnects after a dropped SSH channel reuse it
silently); disconnecting and reconnecting prompts again. Use
**FortiGate: Edit Profile** -> *Remove saved password* to switch an existing
profile to prompt-every-session mode.

Alternatively add entries manually in `settings.json`:

```json
"fortigate.profiles": [
  {
    "id": "lab",
    "name": "Lab FortiGate",
    "host": "10.0.0.1",
    "port": 22,
    "username": "admin",
    "authMethod": "password"
  }
]
```

Then run **FortiGate: Edit Profile** -> *Update password* to save the secret.

### Connect and edit

1. Open the FortiGate activity-bar view.
2. Click the plug icon (or run **FortiGate: Connect**) and pick a profile.
3. Browse the tree. Click a leaf (`firewall policy/1`, `system global`, ...)
   to open it as a virtual file.
4. Edit normally. Save with **Ctrl+S** to stage.
5. Click **Show Pending Changes** to preview the CLI script that will run.
6. Click **Apply Changes** to execute. The extension reads the modified
   sections back and only reports success if they match your edits.

### Edit whole sections or groups at once

Clicking a tabular row (e.g. `firewall policy`) expands it to show each
entry. If you'd rather edit all entries together in one buffer, **right
click the row** and choose **Open Whole Section** - this opens a virtual
file containing the entire `config firewall policy ... end` block with
every `edit` entry inside. Save the buffer to stage every change in it
at once (adds, edits, deletes of entries are all detected by the diff).

For even broader edits, **right click a group row** (e.g. the top-level
`system` node) and choose **Open All Sections In Group** - this
concatenates every `config system ... end` block (global, interface, dns,
dhcp server, ...) into a single editable buffer. Each block is still
staged independently when you save.

### Run commands in a terminal

Run **FortiGate: Open CLI Terminal** (also the terminal icon in the view
title, and **FortiGate CLI** in the terminal panel's `+` dropdown) to get
an interactive shell on the device inside VS Code. It behaves like a
native SSH session: `?` context help, Tab completion, command history,
`--More--` paging, `diagnose` / `execute` commands, live output and
Ctrl+C all work, and the device sees the real size of the terminal panel.

- With a device connected, the terminal opens on that device with the same
  credentials. Otherwise you pick a profile; no config needs to be loaded.
- Each terminal has its own SSH connection, separate from the one that
  reads and applies configuration, so the two never get in each other's way.
  You can open several.
- When the shell ends (`exit`, or the device's idle `admintimeout`), the
  terminal stays open and **Enter** reconnects.
- Commands typed in a terminal take effect immediately, exactly as in any
  SSH client: they are **not** staged, previewed or verified. If you
  change configuration there, run **Refresh Configuration** afterwards
  (the extension offers it when the terminal session ends) so the tree and
  any pending changes are based on the current device state.

### Agent access (MCP)

AI agents such as Claude Code can work with the connected FortiGate through
this extension: analyse the configuration, run diagnostics, troubleshoot,
and prepare configuration changes. The extension hosts a small
[MCP](https://modelcontextprotocol.io) server inside VS Code; the agent
talks to that server, and the server uses the session you opened. It is
off until you turn it on.

**The guarantee: agents cannot apply anything.** There is no apply tool
and no tool that runs a configuration command. An agent can *stage* a
change, exactly as saving a virtual file does; it reaches the device only
when you run **Apply Changes** yourself.

When the staging area holds agent-proposed changes, Apply binds what is
sent to what you reviewed:

1. Staging is locked. From this moment until the apply has finished or you
   cancelled, agents can neither stage nor withdraw anything, nor refresh
   the configuration.
2. The pending-changes preview of that locked state opens, together with a
   notification: *review the pending changes in the preview. N of M change
   set(s) were proposed by an AI agent*. It adds whether the script
   **changed since you last opened a preview**, or whether you have not
   opened one before. Nothing covers the preview, so read all of it: the
   header states the number of command lines, and names every line longer
   than 200 characters (the preview opens with word wrap on).
3. Only **Continue to Apply…** on that notification leads to the
   confirmation dialog, which lists the agent's change sets with its stated
   reasons and asks for **Apply Reviewed Changes**. **Cancel**, or
   dismissing the notification, applies nothing and releases the lock. If
   the notification has slid away, it is behind the bell icon in the
   status bar.
4. Before anything is sent, the script is compared once more with the one
   in the preview; the apply is abandoned if the staging area or the loaded
   configuration moved in the meantime.

Agent-staged changes are also marked in the preview header
(`# Proposed by an AI agent (unverified): ...`), in the status bar
(`3 pending (2 agent)`) and with an `A` badge in the tree. The agent's
note is its own claim about the change, not a description you can rely
on: the commands in the preview are what counts. Notifications never
contain text written by an agent.

#### Set up with Claude Code

1. Command Palette -> **FortiGate: Set Up Agent Access**. Confirm the
   dialog; this enables `fortigate.agent.enabled`, creates an access token
   and starts the server. A robot icon in the status bar shows that agent
   access is on.
2. Pick **Register with Claude Code for this workspace** (or the
   user-scope variant). The extension runs `claude mcp add` for you. The
   token is passed to that command as a process argument (see
   [Security model](#security-model)); pick a **Copy** entry instead if
   that is not acceptable on your machine.
3. Restart the Claude Code session, or run `/mcp` in it to reconnect.
4. Connect to a FortiGate in VS Code as usual. Agents cannot connect,
   disconnect or switch devices.

If the `claude` command cannot be run from VS Code, or you use another
MCP client, pick one of the **Copy** entries instead and register by hand:

```bash
claude mcp add --transport http --scope local fortigate http://127.0.0.1:<port>/mcp \
  --header "Authorization: Bearer <token>"
```

The token is a credential. `--scope local` keeps it in your own Claude
Code configuration; do not put it in a project's shared `.mcp.json` or
commit it. **FortiGate: Rotate Agent Access Token** replaces it (run the
setup again afterwards), and **FortiGate: Disable Agent Access** stops the
server. Agents built into VS Code (1.101 or later) find the server by
themselves while it is running.

#### Tools

| Tool | What the agent can do with it |
|------|-------------------------------|
| `fortigate_status` | See whether a device is connected and which one (profile name and host), how old the loaded configuration is, what is pending and what you permit. |
| `fortigate_list_config` | List configuration sections, or the entries of a table with a few fields. |
| `fortigate_get_config` | Read the CLI text of a section or of selected entries. |
| `fortigate_search_config` | Search the configuration for literal text (no regex). |
| `fortigate_run_command` | Run one read-only diagnostic command (see below). |
| `fortigate_refresh_config` | Re-read the configuration from the device. Refused while anything is staged or under review. |
| `fortigate_stage_changes` | Stage a CLI patch for your review, or dry-run it. |
| `fortigate_get_pending_changes` | See what is staged, by whom, and the script Apply would send. |
| `fortigate_unstage_changes` | Withdraw changes an agent staged. Your own edits are out of its reach. |

#### Diagnostic commands

`fortigate_run_command` takes one CLI line per call. What is accepted is
decided by `fortigate.agent.commands`:

| Value | Effect |
|-------|--------|
| `off` | No commands at all. |
| `allowlist` (default) | Only the built-in allowlist, plus `fortigate.agent.extraAllowedCommands`. |
| `ask` | As `allowlist`; any other `get` / `show` / `diagnose` line, and a ping or traceroute to a hostname, is shown to you in a dialog and runs once if you approve that exact line within 60 seconds. |
| `askAlways` | Every command needs your approval. |

The built-in allowlist covers:

- `show ...` and `show full-configuration ...`;
- `get <family> ...` for a fixed list of read-only families (`system`,
  `router`, `vpn`, `firewall`, `hardware`, `user`, `log` and the other
  feature families). `get` is not read-only by construction, so any other
  `get` line needs your approval, and `get test ...` (the daemon test
  interface, which can restart daemons) is refused outright;
- a fixed set of `diagnose` commands: session list and statistics, HA
  status and checksums, VPN tunnel and IKE gateway lists, routes, ARP,
  addresses, interface and NIC information, memory, policy lookup, update
  versions, `debug crashlog read`, `sys top` with a bounded run, and
  header-only packet sniffing with a packet count of at most 100;
- `execute ping` / `traceroute` to an IPv4 literal and `ping6` /
  `tracert6` to an IPv6 literal, `ping-options`, `log display`,
  `log filter`, `time`, `date` and `dhcp lease-list`. A **hostname**
  needs your approval: it makes the firewall resolve a name the agent
  chose, and DNS lookups are a way to carry data out.

`| grep` is never sent to the device. Where a command accepts it
(`get`, `show` and most `diagnose` commands), the extension runs the bare
command, redacts the output, and then filters it itself: `| grep <text>`
keeps the lines containing `<text>` as a **literal substring** (not a
regular expression), with the flags `-i`, `-v`, `-n`, `-A`, `-B` and
`-C`. A filter therefore only ever matches text the agent is allowed to
see, and cannot be used to probe secret values.

Refused in every mode, approval or not: `config` / `edit` / `set` / `end`
and the other configuration words, shell metacharacters, any command
containing a word such as `clear`, `reset`, `delete`, `kill`, `restart`,
`reboot`, `restore`, `backup`, `enable`, `disable`, `add`, `remove`,
`up`, `down`, `start` or `stop` (also when abbreviated), `diagnose debug`
(including `diagnose debug config-error-log read`, which prints rejected
configuration lines with their secrets in a form redaction cannot parse),
`diagnose test` and `get test`, and every `execute` command that is not
listed.

About the approval dialog (`ask` / `askAlways`): it shows the exact line
that will be typed on the device, and a local `| grep` filter separately.
**The extension cannot tell whether a command outside the allowlist
changes the device**; the deny list catches the obvious cases only, so
read the line before you approve it. **Deny** is the default button: Enter
and Esc both deny. At most one dialog is shown and one request waits
behind it; further requests are refused without asking, and after a
denial or a timeout every request is refused for 30 seconds. The same
caution applies to `fortigate.agent.extraAllowedCommands`: a prefix
permits every subcommand beneath it, without a dialog.

Diagnostics run on an SSH connection of their own, opened with the
credentials of your session and closed after a minute of inactivity, so a
slow or hung command never disturbs the session that reads and applies
configuration. Be aware of what that means: the commands run with *your*
admin account's rights. The allowlist is enforced by this extension on
your machine, not by the FortiGate, and a separate read-only admin
profile on the device does not come into play because the agent has no
login of its own. Queued commands are dropped, and the connection closed,
when you disable agent access, rotate the token, disconnect or switch
devices; a command is only ever run on the device session that was active
when the agent asked for it.

#### Staging by agents

- The agent sends a patch: only the `config` / `edit` / `set` / `unset` /
  `delete` lines that change something. It is merged onto the
  configuration as currently staged, so what the patch does not mention is
  kept, and the result goes through the same diff, preview and verified
  apply as your own edits.
- Not stageable by an agent: the order of entries (there is no `move`;
  new entries are appended, so reorder firewall policies yourself),
  multi-line values such as certificates, and encrypted (`ENC ...`) or
  redacted values. A setting the patch leaves out keeps its value.
- Also refused, because the result could not be reviewed or verified
  reliably:
  - `delete X` followed by `edit X` for the same entry in one patch
    (modify the entry in place, or have the delete applied first);
  - numeric entry ids with leading zeros (`edit 01`) and `edit 0`, which
    the device would resolve to a different entry than the one shown;
  - invisible characters, bidirectional formatting characters and
    non-ASCII spaces in names and values;
  - a `set` line longer than 1000 characters.
- An agent can withdraw what an agent staged. A change set that holds both
  your edits and an agent's counts as agent-involved for the review, and
  the agent cannot withdraw it.
- **FortiGate: Discard Agent-Staged Changes** drops everything agents
  staged and leaves your own edits in place.
- `fortigate.agent.allowStaging` turns staging by agents off altogether.

#### Secrets

With `fortigate.agent.redactSecrets` on (the default), passwords,
pre-shared keys, private keys, tokens and all `ENC ...` values are
replaced with `<redacted>` in configuration text, search results and
command output before the agent sees them. This is **best effort**, not a
guarantee. Redaction goes by three things: the *name* of the setting
(`password`, `psksecret`, `*-key`, `community`, ...), the `ENC ...` form
of a value, and PEM private-key blocks; plus a few rules that depend on
where a setting sits (the `name` of an SNMP community entry, the headers
of an automation webhook, `user:password@` inside a URL). A secret kept
under a name the rules do not know (a password in a comment or a
description, a token in a custom field) is not recognised, and command
output in a format the rules do not expect can carry one through.
Everything else in the configuration (addresses, topology, user names,
policies) is sent to the agent, and so to the model provider behind it,
as it is. Look at what your configuration contains before you point an
agent at a production device.

#### Security model

- The server listens on `127.0.0.1` only; that is not configurable.
- Every request needs the bearer token, a 256-bit random value kept in VS
  Code's `SecretStorage`. The token is long-lived: it changes only when
  you run **FortiGate: Rotate Agent Access Token**.
- **Do not use agent access on a host you share with other users.** A
  port on 127.0.0.1 is reachable by, and can be bound by, every local
  user and process. The port number is remembered so that registered
  agents keep working across restarts; whenever VS Code is *not*
  listening on it (VS Code closed, agent access disabled, before the
  extension has started), any local process can bind that port, and the
  agent's next connection hands it the token and talks to it as if it
  were this extension. The extension cannot detect that. If the status
  bar reports that the port is already in use and you do not know by
  what, or if in any doubt, rotate the token and register the agent
  again.
- When the extension registers the server with Claude Code, the token is
  passed to `claude mcp add` as a process argument. For the moment that
  command runs, other local users can read it from the process list on
  Linux and macOS, and command-line auditing (for example Windows event
  4688 or an EDR agent) may keep it permanently. The **Copy** entries put
  it on the clipboard instead, only when you ask for it. Rotate the token
  if it may have been seen.
- All VS Code windows share one port and one token, and a registration
  does not say which window it is meant for. The window that binds the
  port first serves the agents; every other window shows a warning on
  each failed start and keeps a warning item in the status bar. An agent
  started in one project can therefore end up working with the FortiGate
  connected in another window: `fortigate_status` names the profile,
  host and workspace it is talking to, and staged changes appear in the window that
  serves.
- Notifications never show text written by an agent or read from the
  device unfiltered (VS Code would render a `[label](command:...)` in it
  as a clickable link). Agent notes appear only in the preview header and
  in modal dialogs, as plain text.
- Requests whose `Host` header is not the loopback address, or that carry
  an `Origin` header, are refused, so a web page in your browser cannot
  reach the server.
- All `fortigate.agent.*` settings are application-scoped: they are read
  from your user settings only. A workspace (for example a cloned
  repository's `.vscode/settings.json`) can neither turn the server on nor
  widen the allowlist.
- Every tool call is written to the **FortiGate Agent** output channel
  (**FortiGate: Show Agent Activity Log**, or click the robot icon): time,
  client, tool, arguments, outcome and size, with full command lines and
  refused requests. Staged scripts are logged with secret values redacted.
- Text that comes from the device can contain content planted by third
  parties (a hostname, a log line, a comment). It is handed to the agent
  marked as untrusted data, but no marking makes a language model immune
  to it. Your review at Apply is the control that counts.

## How it works

```
ssh show  ->  AST (pristine)
                |
                v
    tree view + virtual file system
                |
      editor save (Ctrl+S)
                |
                v
    staged-overlay AST
                |
            apply:
    pristine vs staged -> minimal CLI script
                |
                v
    runScript over SSH (per top-level config path)
                |
                v
    show each touched path -> parse -> compare with expected
                |
      all match -> success, refresh pristine, clear staging
      mismatch  -> error, staging kept so you can retry
```

Key design decisions:

- **Fine-grained diff** over section-replace. Only the `set` / `unset` /
  `edit` / `delete` lines that actually change are sent, which minimises
  the blast radius of a misclick and preserves settings you didn't touch.
- **Single-VDOM** scope for now; the tree/URI layout is designed so VDOM
  support can be added later by prefixing the URI with a `vdom/<name>/` segment.
- **Paging disabled at session start** (`config system console` /
  `set output standard`) so `show` returns the whole config in one buffer.
- **Prompt detection** is regex-based (`<hostname>[ (vdom)] #` at buffer end),
  overridable via `fortigate.readyPromptRegex` in settings.
- **Post-login disclaimer**: on a device with `set post-login-banner enable`
  the extension's own connections (config session, agent diagnostics) answer
  the `(Press 'a' to accept):` prompt with `a` when they connect, and note it
  in the log. The interactive terminal does not: there the disclaimer is shown
  and you press the key yourself, as in any SSH client.
- **Session keepalive & auto-reconnect**: a trivial `get system status` is sent
  every ~3 minutes so FortiGate's default 5-minute `admintimeout` does not kill
  the CLI shell. If the session is dropped anyway (network blip, manual
  `execute ssh-session close-all`, etc.), the next Refresh / Apply / open
  transparently re-opens the SSH connection before running the command. Read
  operations (Refresh) are retried once if they fail mid-flight; Apply is not
  retried to avoid re-executing commands that may already have committed on the
  device.

## Extension settings

| Key | Purpose |
|-----|---------|
| `fortigate.profiles` | Array of connection profiles. |
| `fortigate.readyPromptRegex` | Regex used to detect the device prompt. |
| `fortigate.commandTimeoutMs` | Per-command timeout (ms). Default 30000. |
| `fortigate.agent.enabled` | Serve AI agents through the local MCP server. Default `false`. |
| `fortigate.agent.port` | Port on 127.0.0.1. Default `0`: pick a free port once and keep it. |
| `fortigate.agent.allowStaging` | Let agents stage changes for your review. Default `true`. |
| `fortigate.agent.commands` | Diagnostic commands for agents: `off`, `allowlist` (default), `ask`, `askAlways`. |
| `fortigate.agent.extraAllowedCommands` | Extra command prefixes agents may run without asking; a prefix permits every subcommand beneath it. Default none. |
| `fortigate.agent.redactSecrets` | Hide secret values from agents (best effort, by setting name, `ENC` and PEM). Default `true`. |
| `fortigate.agent.maxOutputChars` | Most device text returned by one tool call. Default 40000. |

The `fortigate.agent.*` settings are read from your user settings only;
values in workspace settings are ignored.

## Commands

| Command | What it does |
|---------|--------------|
| FortiGate: Add / Edit / Remove Profile | Manage profiles and their secrets. |
| FortiGate: Connect / Disconnect | Open or close the SSH session. |
| FortiGate: Refresh Configuration | Re-run `show` and rebuild the tree. |
| FortiGate: Show Pending Changes | Preview the CLI script in a read-only editor. |
| FortiGate: Apply Changes | Run the script, verify the read-back, commit or surface mismatches. With agent-proposed changes: preview and review notification first, then the confirmation. |
| FortiGate: Discard Staged Changes | Drop all staging without touching the device. |
| FortiGate: Open CLI Terminal | Open an interactive shell on the device in a VS Code terminal. |
| FortiGate: Set Up Agent Access | Turn agent access on and register the server with Claude Code or another MCP client. |
| FortiGate: Disable Agent Access | Turn agent access off and stop the server. The token is kept. |
| FortiGate: Rotate Agent Access Token | Replace the access token; registered agents need the setup again. |
| FortiGate: Show Agent Activity Log | Open the audit log of agent tool calls. |
| FortiGate: Discard Agent-Staged Changes | Drop the changes agents staged, keeping your own. |

## Scripts

```bash
npm run build    # production bundle to dist/extension.js
npm run watch    # esbuild watch mode
npm run unit     # parser + diff unit tests
npm run lint     # eslint
```

## Limitations and out-of-scope

- Multi-VDOM devices: browsing/editing is scoped to the current VDOM as
  seen by the SSH user (typically `root`). Explicit VDOM navigation is
  not yet implemented.
- 2FA / keyboard-interactive authentication (e.g. FortiToken) is not
  currently supported.
- Nested `config` blocks are included inside an entry's virtual file and
  re-written together with the entry; they cannot be edited in isolation yet.
- There is no offline "draft" mode; editing requires a live SSH session.
- Agent access is served by one VS Code window per port, and all windows
  share that port and the token. A second window with the extension finds
  the port taken and does not start a server (a warning is shown and the
  status bar keeps showing it); agents work with the device connected in
  the window that bound the port first, whichever project they were
  started in. See [Security model](#security-model).

## Safety notes

- **Always review** the preview produced by *Show Pending Changes*,
  above all when it contains changes proposed by an AI agent.
- Apply is transactional per top-level path. If one path fails, earlier
  paths have already been committed on the device.
- Read-back verification runs after the apply completes. A mismatch does
  not automatically roll back (FortiGate CLI has no generic rollback); it
  is surfaced so you can remediate manually.

## License

MIT
