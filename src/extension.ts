import * as vscode from 'vscode';
import { AgentService, registerAgentCommands } from './agent/agentService';
import { registerCommands } from './commands';
import { ProfileStore } from './connection/profileStore';
import { SessionManager } from './connection/session';
import { StagedChanges } from './staging/stagedChanges';
import { ConfigTreeProvider } from './tree/configTreeProvider';
import { FortigateFs, FORTIGATE_SCHEME } from './fs/fortigateFs';
import { StatusBar } from './ui/statusBar';
import { TreeDecorationProvider } from './tree/decorationProvider';
import { Logger } from './util/logger';

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const logger = new Logger('FortiGate');
  context.subscriptions.push(logger);
  logger.info('Activating FortiGate extension');

  const profiles = new ProfileStore(context);
  const staged = new StagedChanges();
  const sessions = new SessionManager(profiles, logger);
  context.subscriptions.push(staged, sessions);

  const fs = new FortigateFs(sessions, staged);
  context.subscriptions.push(
    fs,
    vscode.workspace.registerFileSystemProvider(FORTIGATE_SCHEME, fs, {
      isCaseSensitive: true,
      isReadonly: false,
    }),
  );

  const tree = new ConfigTreeProvider(sessions, staged);
  const view = vscode.window.createTreeView('fortigateConfig', {
    treeDataProvider: tree,
    showCollapseAll: true,
  });
  context.subscriptions.push(view);

  const decorations = new TreeDecorationProvider(sessions, staged);
  context.subscriptions.push(vscode.window.registerFileDecorationProvider(decorations));

  // Agent (MCP) access. Constructing it opens nothing; the server only listens
  // once the user has enabled `fortigate.agent.enabled`.
  const agent = new AgentService(context, { sessions, staged, logger });
  context.subscriptions.push(agent);
  registerAgentCommands(context, agent);

  const statusBar = new StatusBar(sessions, staged, agent);
  context.subscriptions.push(statusBar);

  registerCommands(context, {
    profiles,
    sessions,
    staged,
    tree,
    fs,
    logger,
    view,
  });

  // Reflect connection/pending state to menus via contexts
  const refreshContexts = () => {
    const connected = sessions.activeProfile() !== undefined;
    vscode.commands.executeCommand('setContext', 'fortigate.connected', connected);
    vscode.commands.executeCommand('setContext', 'fortigate.hasPending', staged.count() > 0);
  };
  context.subscriptions.push(
    sessions.onDidChange(refreshContexts),
    staged.onDidChange(refreshContexts),
  );
  refreshContexts();

  // Last, and never awaited: a server that cannot start (busy port, ...) must
  // not break or delay activation of the rest of the extension.
  void agent.start().catch((err) => logger.error('FortiGate agent server failed to start', err));
}

export function deactivate(): void {
  // Sessions are disposed via context.subscriptions
}
