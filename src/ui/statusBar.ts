import * as vscode from 'vscode';
import { SessionManager } from '../connection/session';
import type { AgentService } from '../agent/agentService';
import { StagedChanges } from '../staging/stagedChanges';

/**
 * Keeps a single status-bar item in sync with the connection state and the
 * pending-change counter. Clicking it opens the pending-changes preview when
 * there are staged edits, or the connect flow otherwise.
 *
 * A second, small item appears while agent (MCP) access is enabled, so an
 * administrator can always see that agents may be reading from this window.
 */
export class StatusBar implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;
  private readonly agentItem: vscode.StatusBarItem | undefined;
  private readonly subs: vscode.Disposable[] = [];

  constructor(
    private readonly sessions: SessionManager,
    private readonly staged: StagedChanges,
    private readonly agent?: AgentService,
  ) {
    this.item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 500);
    this.subs.push(this.item);
    this.subs.push(sessions.onDidChange(() => this.render()));
    this.subs.push(staged.onDidChange(() => this.render()));
    this.render();
    this.item.show();
    if (agent) {
      this.agentItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 499);
      this.agentItem.command = 'fortigate.agent.showLog';
      this.subs.push(this.agentItem);
      this.subs.push(agent.onDidChangeState(() => this.renderAgent()));
      this.renderAgent();
    }
  }

  dispose(): void {
    for (const s of this.subs) s.dispose();
  }

  private render(): void {
    const profile = this.sessions.activeProfile();
    const session = this.sessions.active();
    const count = this.staged.count();
    if (!profile) {
      this.item.text = '$(debug-disconnect) FortiGate';
      this.item.tooltip = 'Click to connect to a FortiGate appliance.';
      this.item.command = 'fortigate.connect';
      return;
    }
    const live = session?.connected ?? false;
    const icon = live ? '$(plug)' : '$(sync~spin)';
    const byAgent = this.staged.agentInvolved().length;
    const share = byAgent > 0 ? ` (${byAgent} agent)` : '';
    const pending = count > 0 ? `  $(edit) ${count} pending${share}` : '';
    const suffix = live ? '' : '  (reconnecting)';
    this.item.text = `${icon} FortiGate: ${profile.name ?? profile.id}${suffix}${pending}`;
    this.item.tooltip = !live
      ? 'FortiGate session dropped. It will reconnect automatically on the next operation.'
      : count > 0
        ? byAgent > 0
          ? `Click to preview the pending CLI changes. ${byAgent} change set(s) were proposed by an AI agent.`
          : 'Click to preview the pending CLI changes.'
        : 'Click to refresh the FortiGate configuration.';
    this.item.command = count > 0 ? 'fortigate.showPendingChanges' : 'fortigate.refreshConfig';
  }

  private renderAgent(): void {
    const item = this.agentItem;
    if (!item || !this.agent) return;
    const state = this.agent.state();
    if (!state.enabled) {
      item.hide();
      return;
    }
    if (state.listening) {
      item.text = '$(hubot)';
      item.backgroundColor = undefined;
      item.tooltip =
        `FortiGate agent access is ON — 127.0.0.1:${state.port}. Agents can read config, ` +
        'run allowlisted diagnostics and stage changes; they cannot apply. Click for the activity log.';
    } else {
      // Stays visible, with a label and a warning colour, for as long as the
      // server is enabled but not serving: an agent that appears to be
      // working is then talking to another window or another program, and a
      // one-off notification is easy to miss.
      item.text = '$(hubot) $(warning) agents: not served here';
      item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      item.tooltip =
        `FortiGate agent access is enabled but NOT running in this window: ${state.error ?? 'the server is not listening'} ` +
        'Run "FortiGate: Set Up Agent Access" to retry. Click for the activity log.';
    }
    item.show();
  }
}
