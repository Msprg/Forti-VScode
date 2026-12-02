/**
 * The seam between the agent tools (`tools.ts`) and the extension.
 *
 * Types only, and free of `vscode`, so the whole tool surface can be tested
 * against an in-memory fake. The interface is the security boundary of the
 * agent feature: whatever is not on it, an agent cannot do. It deliberately
 * offers no way to apply staged changes, run a configuration script, read
 * credentials or open a connection; those stay with the human administrator.
 */
import { Document } from '../parser';
// Type-only: stagedChanges.ts imports 'vscode' and this module must stay vscode-free.
import type { StagedOrigin, StagedOverride, StagedTarget } from '../staging/stagedChanges';

/**
 * What the agent may do with diagnostic commands:
 *  - 'off':       none at all;
 *  - 'allowlist': only commands the built-in policy (plus the administrator's
 *                 extra prefixes) allows;
 *  - 'ask':       as 'allowlist', and other get/show/diagnose lines (plus a
 *                 ping or traceroute to a hostname) after the administrator
 *                 approved that exact line. Nothing establishes that such a
 *                 line is read-only: the policy only knows it is not denied;
 *  - 'askAlways': every command needs the administrator's approval.
 */
export type CommandMode = 'off' | 'allowlist' | 'ask' | 'askAlways';

/** The administrator's `fortigate.agent.*` settings, read afresh on every tool call. */
export interface AgentSettings {
  /** Whether the agent may stage (and unstage its own) edits. */
  allowStaging: boolean;
  commandMode: CommandMode;
  /** Extra command prefixes the administrator allowed; still subject to the hard-deny rules. */
  extraAllowedCommands: string[];
  /** Hide secrets in everything handed to the agent. */
  redactSecrets: boolean;
  /** Upper bound on the characters of device-derived text returned by one tool call. */
  maxOutputChars: number;
}

export interface BackendStatus {
  connected: boolean;
  reconnecting: boolean;
  profile?: { id: string; name: string; host: string };
  /**
   * Name of the VS Code window (workspace) that serves the agent, if it has
   * one. All windows share one port and token, so this is how an agent, and
   * the user reading its answer, can tell which window it reached.
   */
  workspace?: string;
  configLoaded: boolean;
  /** When the configuration was last read from the device, epoch ms. */
  configLoadedAt?: number;
}

export interface PendingOverride {
  target: StagedTarget;
  origin: StagedOrigin;
  note?: string;
}

/** Everything the tools may do. Deliberately has no apply, no script execution, no credentials, no connect. */
export interface AgentBackend {
  status(): BackendStatus;
  settings(): AgentSettings;
  /** The configuration as last read from the device. */
  deviceDocument(): Document | undefined;
  /** The device configuration with every staged override applied. */
  stagedDocument(): Document | undefined;
  /** Re-read the configuration from the device. Rejects with a message fit for the agent if not connected. */
  refreshConfig(): Promise<void>;
  /** Run one already policy-checked diagnostic command; the output is returned verbatim. */
  runDiagnostic(
    command: string,
    opts: { timeoutMs: number; maxOutputBytes: number },
  ): Promise<{ output: string; pagerStopped: boolean; durationMs: number }>;
  /** Ask the human to approve this exact command line. Resolves false on deny or timeout. */
  requestCommandApproval(command: string, reason: string): Promise<boolean>;
  pending(): PendingOverride[];
  /** True while the administrator is reviewing or applying; the staging area must not move then. */
  reviewLocked(): boolean;
  /** Stage overrides, always with origin 'agent'. */
  stage(overrides: StagedOverride[], note: string): void;
  unstage(targets: StagedTarget[]): void;
}
