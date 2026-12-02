import * as vscode from 'vscode';
import { ProfileStore, ResolvedProfile, StoredProfile } from '../connection/profileStore';
import { InteractiveShell } from '../connection/sshShell';
import { FortigateTerminal } from '../terminal/fortigateTerminal';
import { ConnectCancelledError, FortigateSession, SessionManager } from '../connection/session';
import { StagedChanges, StagedOverride } from '../staging/stagedChanges';
import { ConfigTreeProvider, FortiNode } from '../tree/configTreeProvider';
import { FortigateFs } from '../fs/fortigateFs';
import { Logger } from '../util/logger';
import { applyChanges, ApplyMismatchError } from '../commit/applyRunner';
import { build as buildScript, ChangeScript } from '../commit/diffEngine';
import { PREVIEW_SCHEME, PreviewProvider, makePreviewUri } from '../commit/previewProvider';
import { makeBlockUri, makeGroupFileUri } from '../fs/uri';
import {
  buildPendingPreview,
  previewFreshness,
  ReviewedPreview,
  reviewNoticeText,
  scriptDigest,
} from '../commit/reviewGate';
import { Document } from '../parser';
import { notificationSafe, singleLine } from '../util/safeText';

export interface CommandContext {
  profiles: ProfileStore;
  sessions: SessionManager;
  staged: StagedChanges;
  tree: ConfigTreeProvider;
  fs: FortigateFs;
  logger: Logger;
  view: vscode.TreeView<unknown>;
}

export function registerCommands(
  context: vscode.ExtensionContext,
  c: CommandContext,
): void {
  const preview = new PreviewProvider();
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(PREVIEW_SCHEME, preview),
  );

  const register = (id: string, cb: (...args: any[]) => any): void => {
    context.subscriptions.push(vscode.commands.registerCommand(id, cb));
  };

  register('fortigate.addProfile', () => addProfile(c));
  register('fortigate.editProfile', () => editProfile(c));
  register('fortigate.removeProfile', () => removeProfile(c));
  register('fortigate.connect', () => connect(c));
  register('fortigate.disconnect', () => disconnect(c));
  register('fortigate.refreshConfig', () => refreshConfig(c));
  register('fortigate.openNode', (uri: vscode.Uri) => openNode(uri));
  register('fortigate.openWholeSection', (node: FortiNode | vscode.Uri) =>
    openWholeSection(node),
  );
  register('fortigate.openGroup', (node: FortiNode | vscode.Uri) => openGroup(c, node));
  register('fortigate.showPendingChanges', () => showPendingChanges(c, preview));
  register('fortigate.applyChanges', () => applyStaged(c, preview));
  register('fortigate.discardStaged', () => discardStaged(c));
  register('fortigate.openTerminal', () => openTerminal(c));

  // Also offer the terminal in the terminal panel's "+" dropdown.
  context.subscriptions.push(
    vscode.window.registerTerminalProfileProvider(TERMINAL_PROFILE_ID, {
      provideTerminalProfile: async () => {
        // VS Code reports an empty result or a rejection as an internal-looking
        // error, so a cancelled pick yields a terminal that closes at once.
        let options: vscode.ExtensionTerminalOptions | undefined;
        try {
          options = await terminalOptions(c);
        } catch (err) {
          reportTerminalError(c, err);
        }
        return new vscode.TerminalProfile(options ?? selfClosingTerminal());
      },
    }),
  );
}

async function addProfile(c: CommandContext): Promise<void> {
  const id = await vscode.window.showInputBox({
    prompt: 'Profile id (unique, no spaces)',
    validateInput: (v) => (/^[A-Za-z0-9_.-]+$/.test(v) ? undefined : 'Use letters, digits, _ . -'),
  });
  if (!id) return;
  if (c.profiles.get(id)) {
    vscode.window.showErrorMessage(`Profile '${notificationSafe(id)}' already exists.`);
    return;
  }
  const name = await vscode.window.showInputBox({ prompt: 'Display name', value: id });
  if (name === undefined) return;
  const host = await vscode.window.showInputBox({ prompt: 'Host or IP' });
  if (!host) return;
  const portStr = await vscode.window.showInputBox({
    prompt: 'SSH port',
    value: '22',
    validateInput: (v) => (/^\d+$/.test(v) ? undefined : 'Numeric port'),
  });
  if (portStr === undefined) return;
  const username = await vscode.window.showInputBox({ prompt: 'SSH username', value: 'admin' });
  if (!username) return;
  const method = (await vscode.window.showQuickPick(
    [
      { label: 'Password', value: 'password' },
      { label: 'SSH key', value: 'key' },
    ],
    { placeHolder: 'Authentication method' },
  )) as { value: 'password' | 'key' } | undefined;
  if (!method) return;

  const profile: StoredProfile = {
    id,
    name,
    host,
    port: parseInt(portStr, 10),
    username,
    authMethod: method.value,
  };

  if (method.value === 'password') {
    const pw = await vscode.window.showInputBox({
      prompt: `Password for ${username}@${host}`,
      password: true,
      placeHolder: 'Leave empty to be prompted on every connection',
      ignoreFocusOut: true,
    });
    if (pw === undefined) return;
    await c.profiles.upsert(profile);
    if (pw === '') {
      await c.profiles.setPassword(id, undefined);
      vscode.window.showInformationMessage(
        `FortiGate profile '${notificationSafe(id)}' saved without a password. You will be prompted on each connect.`,
      );
    } else {
      await c.profiles.setPassword(id, pw);
    }
  } else {
    const useFile = await vscode.window.showQuickPick(
      [
        { label: 'Read from file on disk', value: 'file' },
        { label: 'Paste private key content', value: 'paste' },
      ],
      { placeHolder: 'Where is the private key?' },
    );
    if (!useFile) return;
    if (useFile.value === 'file') {
      const keyPath = await vscode.window.showInputBox({
        prompt: 'Path to private key (e.g. ~/.ssh/id_ed25519)',
      });
      if (!keyPath) return;
      profile.privateKeyPath = keyPath;
      await c.profiles.upsert(profile);
    } else {
      const keyText = await vscode.window.showInputBox({
        prompt: 'Paste private key content (will be stored in SecretStorage)',
        password: true,
      });
      if (!keyText) return;
      await c.profiles.upsert(profile);
      await c.profiles.setPrivateKey(id, keyText);
    }
    const passphrase = await vscode.window.showInputBox({
      prompt: 'Key passphrase (leave empty if none)',
      password: true,
    });
    if (passphrase) await c.profiles.setPassphrase(id, passphrase);
  }
  vscode.window.showInformationMessage(`FortiGate profile '${notificationSafe(id)}' saved.`);
}

async function editProfile(c: CommandContext): Promise<void> {
  const p = await pickProfile(c);
  if (!p) return;
  const action = await vscode.window.showQuickPick(
    [
      { label: 'Update password', value: 'pw' },
      { label: 'Remove saved password (prompt on every connect)', value: 'pw-clear' },
      { label: 'Update private key (paste)', value: 'key' },
      { label: 'Update key passphrase', value: 'pass' },
      { label: 'Edit host/user/port', value: 'conn' },
    ],
    { placeHolder: `Edit profile ${p.id}` },
  );
  if (!action) return;
  switch (action.value) {
    case 'pw': {
      const v = await vscode.window.showInputBox({
        prompt: 'New password (leave empty to be prompted on every connect)',
        password: true,
        ignoreFocusOut: true,
      });
      if (v === undefined) break;
      if (v === '') {
        await c.profiles.setPassword(p.id, undefined);
        vscode.window.showInformationMessage(
          `Saved password cleared for '${notificationSafe(p.id)}'. You will be prompted on each connect.`,
        );
      } else {
        await c.profiles.setPassword(p.id, v);
      }
      break;
    }
    case 'pw-clear': {
      await c.profiles.setPassword(p.id, undefined);
      vscode.window.showInformationMessage(
        `Saved password cleared for '${notificationSafe(p.id)}'. You will be prompted on each connect.`,
      );
      break;
    }
    case 'key': {
      const v = await vscode.window.showInputBox({ prompt: 'New private key content', password: true });
      if (v !== undefined) await c.profiles.setPrivateKey(p.id, v);
      break;
    }
    case 'pass': {
      const v = await vscode.window.showInputBox({ prompt: 'New key passphrase', password: true });
      if (v !== undefined) await c.profiles.setPassphrase(p.id, v);
      break;
    }
    case 'conn': {
      const host = await vscode.window.showInputBox({ prompt: 'Host or IP', value: p.host });
      if (host === undefined) return;
      const portStr = await vscode.window.showInputBox({
        prompt: 'SSH port',
        value: String(p.port ?? 22),
      });
      if (portStr === undefined) return;
      const username = await vscode.window.showInputBox({ prompt: 'Username', value: p.username });
      if (username === undefined) return;
      await c.profiles.upsert({
        ...p,
        host,
        port: parseInt(portStr, 10),
        username,
      });
      break;
    }
  }
}

async function removeProfile(c: CommandContext): Promise<void> {
  const p = await pickProfile(c);
  if (!p) return;
  const ok = await vscode.window.showWarningMessage(
    `Remove profile '${p.id}'? Stored credentials will also be deleted.`,
    { modal: true },
    'Remove',
  );
  if (ok !== 'Remove') return;
  await c.profiles.remove(p.id);
}

async function pickProfile(c: CommandContext): Promise<StoredProfile | undefined> {
  const list = c.profiles.list();
  if (list.length === 0) {
    vscode.window.showInformationMessage('No FortiGate profiles. Use "FortiGate: Add Profile".');
    return undefined;
  }
  const picked = await vscode.window.showQuickPick(
    list.map((p) => ({ label: p.name ?? p.id, description: `${p.username}@${p.host}:${p.port ?? 22}`, value: p })),
    { placeHolder: 'Pick a FortiGate profile' },
  );
  return picked?.value;
}

async function connect(c: CommandContext): Promise<void> {
  const p = await pickProfile(c);
  if (!p) return;
  // Staged changes belong to the configuration they were made against.
  // Connecting replaces the session (possibly with another device), so they
  // must never survive into it.
  if (c.staged.count() > 0) {
    const ok = await vscode.window.showWarningMessage(
      'You have pending FortiGate changes. Connecting replaces the current session and discards them.',
      { modal: true },
      'Connect anyway',
    );
    if (ok !== 'Connect anyway') return;
  }
  c.staged.clear();
  await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: `Connecting to ${notificationSafe(p.name ?? p.id)}...`,
    },
    async () => {
      try {
        const session = await c.sessions.connect(p.id);
        await session.showAll();
        c.tree.refresh();
        vscode.window.showInformationMessage(`Connected to FortiGate ${notificationSafe(p.name ?? p.id)}.`);
      } catch (err) {
        c.logger.error('Connect failed', err);
        vscode.window.showErrorMessage(`Connection failed: ${notificationSafe(errorMessage(err))}`);
      }
    },
  );
}

async function disconnect(c: CommandContext): Promise<void> {
  if (c.staged.count() > 0) {
    const ok = await vscode.window.showWarningMessage(
      'You have pending FortiGate changes. Disconnecting will discard them.',
      { modal: true },
      'Disconnect anyway',
    );
    if (ok !== 'Disconnect anyway') return;
  }
  c.staged.clear();
  await c.sessions.disconnect();
}

async function refreshConfig(c: CommandContext): Promise<void> {
  const session = c.sessions.active();
  if (!session) {
    vscode.window.showWarningMessage('No active FortiGate session.');
    return;
  }
  if (c.staged.count() > 0) {
    const ok = await vscode.window.showWarningMessage(
      'Refreshing will drop your staged changes. Continue?',
      { modal: true },
      'Refresh',
    );
    if (ok !== 'Refresh') return;
    c.staged.clear();
  }
  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Window, title: 'FortiGate: refreshing configuration' },
    async () => {
      try {
        await session.showAll();
        c.tree.refresh();
      } catch (err) {
        c.logger.error('Refresh failed', err);
        vscode.window.showErrorMessage(`Refresh failed: ${notificationSafe(errorMessage(err))}`);
      }
    },
  );
}

async function openNode(uri: vscode.Uri): Promise<void> {
  const doc = await vscode.workspace.openTextDocument(uri);
  await vscode.languages.setTextDocumentLanguage(doc, 'fortigate-cli');
  await vscode.window.showTextDocument(doc, { preview: false });
}

/**
 * Right-click target on a tabular/singleton block row. Opens the whole
 * `config <path> ... end` section (including every `edit <name>` entry) in a
 * single editor so the user can edit many entries at once and Ctrl+S.
 */
async function openWholeSection(target: FortiNode | vscode.Uri): Promise<void> {
  if (target instanceof vscode.Uri) {
    await openNode(target);
    return;
  }
  if (!target || !target.profileId || !target.path || target.path.length === 0) {
    vscode.window.showWarningMessage('No section to open.');
    return;
  }
  // For both 'block' and 'entry' nodes we point at the enclosing block. For
  // 'group' nodes we fall through to openGroup below when routed there.
  await openNode(makeBlockUri(target.profileId, target.path));
}

/**
 * Right-click target on a group row. Opens a single virtual file containing
 * every `config ... end` block whose path starts with the group prefix. Each
 * block is staged independently when saved.
 */
async function openGroup(
  c: CommandContext,
  target: FortiNode | vscode.Uri,
): Promise<void> {
  if (target instanceof vscode.Uri) {
    await openNode(target);
    return;
  }
  if (!target || target.kind !== 'group') {
    vscode.window.showWarningMessage('Not a group node.');
    return;
  }
  const session = c.sessions.active();
  if (!session) {
    vscode.window.showWarningMessage('No active FortiGate session.');
    return;
  }
  await openNode(makeGroupFileUri(target.profileId, target.path));
}

/**
 * The preview the administrator was last shown: which script, computed
 * against which device configuration. Apply compares the pending script with
 * it to say whether what is about to be applied has been in front of them
 * before, or changed since.
 */
let lastShownPreview: ReviewedPreview | undefined;

/**
 * Set while an agent-involved Apply waits for the administrator's answer to
 * the review notification.
 */
let reviewPending = false;

function reviewedPreviewOf(script: ChangeScript, pristine: Document): ReviewedPreview {
  return { digest: scriptDigest(script.allCommands()), pristine };
}

async function showPendingChanges(
  c: CommandContext,
  preview: PreviewProvider,
): Promise<ReviewedPreview | undefined> {
  const session = c.sessions.active();
  if (!session) {
    vscode.window.showWarningMessage('No active FortiGate session.');
    return undefined;
  }
  const pristine = session.cachedDocument();
  if (!pristine) {
    vscode.window.showWarningMessage('Configuration not loaded yet.');
    return undefined;
  }
  const composed = c.staged.compose(pristine);
  const script = buildScript(pristine, composed);
  const text = buildPendingPreview({
    commands: script.allCommands(),
    changeSets: c.staged.count(),
    agentLines: c.staged.agentInvolved().map(describeAgentOverride),
  });
  const uri = makePreviewUri(`pending-${Date.now()}`);
  preview.set(uri, text);
  const doc = await vscode.workspace.openTextDocument(uri);
  await vscode.languages.setTextDocumentLanguage(doc, 'fortigate-cli');
  await vscode.window.showTextDocument(doc, { preview: true });
  // Recorded only once the editor is actually on screen.
  const shown = reviewedPreviewOf(script, pristine);
  lastShownPreview = shown;
  return shown;
}

/**
 * One line per staged override an AI agent proposed or had a hand in, for
 * display to the administrator in the preview header and in a MODAL dialog's
 * detail. Paths, names and notes are flattened to a single printable line
 * each: notes are written by the agent and must not be able to add lines of
 * their own to a preview or a dialog. Never put the result into a non-modal
 * notification: those render `[label](command:...)` as a clickable link.
 */
function describeAgentOverride(o: StagedOverride): string {
  const path = singleLine(o.path.join(' '), 120);
  const target = o.kind === 'entry' ? `${path} / edit ${singleLine(o.name, 80)}` : path;
  const shared = o.origin === 'mixed' ? ' (also contains your own edits)' : '';
  const note = o.note ? singleLine(o.note, 300) : '';
  return `${target}${shared}${note ? ` — ${note}` : ''}`;
}

/**
 * Apply is the one point where staged changes reach the device, and it is
 * always a human decision.
 *
 * Without agent involvement it is a single modal confirmation. With changes an
 * AI agent proposed, what is applied is bound to what was reviewed:
 *  1. staging is locked first (agents can then neither stage, unstage nor
 *     refresh), and stays locked until the apply finished or was cancelled;
 *  2. the preview of exactly that locked state is opened, with a NON-modal
 *     notification, so the administrator can scroll and read all of it for as
 *     long as they like. The notification says whether this script was in
 *     front of them before;
 *  3. only "Continue to Apply…" leads to the modal confirmation;
 *  4. before sending, the script is checked once more against what was shown.
 * A modal placed directly over a fresh preview would make the preview
 * unreadable, and cancelling it to read would release the lock, letting an
 * agent swap the content between the reading and the next Apply.
 */
async function applyStaged(c: CommandContext, preview: PreviewProvider): Promise<void> {
  const session = c.sessions.active();
  if (!session) {
    vscode.window.showWarningMessage('No active FortiGate session.');
    return;
  }
  if (c.staged.reviewLocked) {
    vscode.window.showWarningMessage(
      reviewPending
        ? 'A FortiGate review is waiting for your answer: open the notifications (bell icon in the status bar) ' +
            'and choose "Continue to Apply…" or "Cancel" on the review notification.'
        : 'A FortiGate apply is already being reviewed or is in progress.',
    );
    return;
  }
  if (c.staged.count() === 0) {
    vscode.window.showInformationMessage('No pending changes.');
    return;
  }
  const pristine = session.cachedDocument();
  if (!pristine) {
    vscode.window.showWarningMessage('Configuration not loaded yet.');
    return;
  }
  if (buildScript(pristine, c.staged.compose(pristine)).isEmpty()) {
    vscode.window.showInformationMessage('No pending changes.');
    return;
  }

  // From here until the apply has finished, agents can neither stage nor
  // unstage (see AgentBackend.stage), nor refresh the configuration.
  c.staged.reviewLocked = true;
  try {
    // Defence in depth besides the lock: remember what is being reviewed.
    const reviewedRevision = c.staged.revision;
    const unchanged = (): boolean =>
      c.staged.revision === reviewedRevision &&
      c.sessions.active() === session &&
      session.cachedDocument() === pristine;
    const movedMessage =
      'Staged changes or the device configuration changed during review; nothing was applied. Review again.';

    const count = c.staged.count();
    const byAgent = c.staged.agentInvolved();
    let message = `Apply ${count} staged change set(s) to the live FortiGate?`;
    let confirm = 'Apply';
    let detail: string | undefined;
    let reviewed: ReviewedPreview | undefined;
    if (byAgent.length > 0) {
      const before = lastShownPreview;
      // Put the exact script in front of the administrator, and leave it readable.
      reviewed = await showPendingChanges(c, preview);
      if (!reviewed) return;
      const answer = await askToContinueReview(
        c,
        session,
        reviewNoticeText(byAgent.length, count, previewFreshness(before, reviewed)),
      );
      if (answer === 'invalidated') {
        vscode.window.showWarningMessage(movedMessage);
        return;
      }
      if (answer !== 'continue') return;
      if (!unchanged()) {
        vscode.window.showWarningMessage(movedMessage);
        return;
      }

      message +=
        ` ${byAgent.length} of them ${byAgent.length === 1 ? 'was' : 'were'} proposed by an AI agent.`;
      confirm = 'Apply Reviewed Changes';
      const shown = byAgent.slice(0, 12).map((o) => `- ${describeAgentOverride(o)}`);
      if (byAgent.length > shown.length) shown.push(`... and ${byAgent.length - shown.length} more`);
      detail =
        `Proposed by an AI agent (the notes are the agent's own words, not verified):\n${shown.join('\n')}\n\n` +
        'The preview you just reviewed shows the exact commands that will be sent. ' +
        'Nothing is applied until you confirm.';
    }

    const ok = await vscode.window.showWarningMessage(message, { modal: true, detail }, confirm);
    if (ok !== confirm) return;
    if (!unchanged()) {
      vscode.window.showWarningMessage(movedMessage);
      return;
    }
    if (reviewed) {
      // The script that would be sent now must be, byte for byte, the one in the preview.
      const now = reviewedPreviewOf(buildScript(pristine, c.staged.compose(pristine)), pristine);
      if (previewFreshness(reviewed, now) !== 'seen') {
        vscode.window.showWarningMessage(movedMessage);
        return;
      }
    }

    await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'FortiGate: applying and verifying...' },
      async () => {
        try {
          const result = await applyChanges(session, c.staged, c.logger);
          c.tree.refresh();
          vscode.window.showInformationMessage(
            `FortiGate apply succeeded: ${result.commandsSent} command(s), ` +
              `verified ${result.pathsVerified.length} section(s).`,
          );
        } catch (err) {
          c.logger.error('Apply failed', err);
          if (err instanceof ApplyMismatchError) {
            c.logger.show();
            vscode.window.showErrorMessage(
              'Apply completed but read-back verification failed. See "FortiGate" output channel for details.',
            );
          } else {
            vscode.window.showErrorMessage(`Apply failed: ${notificationSafe(errorMessage(err))}`);
          }
        }
      },
    );
  } finally {
    c.staged.reviewLocked = false;
  }
}

/**
 * The non-modal step of an agent-involved Apply: a notification with fixed
 * text (see `reviewNoticeText`) that waits while the administrator reads the
 * preview. Resolves 'continue' only on the explicit button; dismissing the
 * notification or "Cancel" resolves 'cancel'.
 *
 * A notification can sit unanswered in the notification centre indefinitely.
 * If the staging area or the session moves meanwhile (the administrator saved
 * an edit, discarded, refreshed or disconnected), the review is void: it
 * resolves 'invalidated' at once so the lock is not held for a review that
 * can no longer end in an apply. A later click on the stale notification is
 * answered with a hint instead of being silently ignored.
 */
function askToContinueReview(
  c: CommandContext,
  session: FortigateSession,
  text: string,
): Promise<'continue' | 'cancel' | 'invalidated'> {
  const proceed = 'Continue to Apply…';
  const cancel = 'Cancel';
  return new Promise((resolve) => {
    let settled = false;
    const subs: vscode.Disposable[] = [];
    const settle = (answer: 'continue' | 'cancel' | 'invalidated'): void => {
      if (settled) return;
      settled = true;
      reviewPending = false;
      for (const sub of subs) sub.dispose();
      resolve(answer);
    };
    reviewPending = true;
    subs.push(
      c.staged.onDidChange(() => settle('invalidated')),
      c.sessions.onDidChange(() => {
        // Fires for reconnects of the same session too; only its end or replacement voids the review.
        if (c.sessions.active() !== session) settle('invalidated');
      }),
      c.sessions.onDidChangeDocument(() => settle('invalidated')),
    );
    vscode.window.showWarningMessage(text, proceed, cancel).then(
      (choice) => {
        if (settled) {
          if (choice === proceed) {
            vscode.window.showInformationMessage(
              'That FortiGate review is no longer current. Run "FortiGate: Apply Changes" again.',
            );
          }
          return;
        }
        settle(choice === proceed ? 'continue' : 'cancel');
      },
      () => settle('cancel'),
    );
  });
}

async function discardStaged(c: CommandContext): Promise<void> {
  if (c.staged.count() === 0) return;
  const ok = await vscode.window.showWarningMessage(
    `Discard ${c.staged.count()} staged change(s)?`,
    { modal: true },
    'Discard',
  );
  if (ok !== 'Discard') return;
  c.staged.clear();
}

const TERMINAL_PROFILE_ID = 'fortigate.terminalProfile';

async function openTerminal(c: CommandContext): Promise<void> {
  try {
    const options = await terminalOptions(c);
    if (options) vscode.window.createTerminal(options).show();
  } catch (err) {
    reportTerminalError(c, err);
  }
}

function reportTerminalError(c: CommandContext, err: unknown): void {
  // Backing out of the password prompt is a decision, not a failure.
  if (err instanceof ConnectCancelledError) return;
  c.logger.error('Could not open FortiGate terminal', err);
  vscode.window.showErrorMessage(`Could not open FortiGate terminal: ${notificationSafe(errorMessage(err))}`);
}

function selfClosingTerminal(): vscode.ExtensionTerminalOptions {
  const closed = new vscode.EventEmitter<void>();
  return {
    name: 'FortiGate',
    pty: {
      onDidWrite: new vscode.EventEmitter<string>().event,
      onDidClose: closed.event,
      open: () => closed.fire(),
      close: () => closed.dispose(),
      handleInput: () => undefined,
    },
  };
}

/**
 * Build an interactive CLI terminal for the connected device, or for a profile
 * the user picks when nothing is connected. Returns `undefined` if the user
 * cancels the pick.
 *
 * The terminal gets an SSH connection of its own. The session behind the
 * config tree is driven by prompt detection and cannot share its shell with a
 * human; a second connection also means the terminal works without (and
 * outlives) that session.
 */
async function terminalOptions(
  c: CommandContext,
): Promise<vscode.ExtensionTerminalOptions | undefined> {
  let profile: ResolvedProfile;
  const active = c.sessions.activeProfile();
  if (active) {
    // Reuse the credentials already in memory, but on a copy: the terminal
    // must not change under the session's feet, nor the other way round.
    profile = { ...active };
  } else {
    const picked = await pickProfile(c);
    if (!picked) return undefined;
    profile = await c.sessions.resolveProfile(picked.id);
  }

  const port = profile.port && profile.port !== 22 ? `:${profile.port}` : '';
  const pty = new FortigateTerminal({
    label: `${profile.username}@${profile.host}${port}`,
    createShell: (handlers) =>
      new InteractiveShell(
        {
          host: profile.host,
          port: profile.port,
          auth: {
            username: profile.username,
            password: profile.password,
            privateKey: profile.privateKey,
            passphrase: profile.passphrase,
          },
          // The terminal can outlive several connects of the tree session;
          // a key pinned since it was opened must be enforced here too.
          hostKeyFingerprint:
            c.profiles.get(profile.id)?.hostKeyFingerprint ?? profile.hostKeyFingerprint,
          logger: c.logger,
        },
        handlers,
      ),
    refreshCredentials: async () => {
      // Picks up a password changed through Edit Profile, or asks again when
      // none is saved (the rejected one may simply have been mistyped).
      const fresh = await c.sessions.resolveProfile(profile.id);
      profile.password = fresh.password;
      profile.privateKey = fresh.privateKey;
      profile.passphrase = fresh.passphrase;
    },
    trustHostKey: (fingerprint) => c.sessions.trustHostKey(profile, fingerprint),
    onSessionEnd: (commandsEntered) => {
      if (commandsEntered) void offerRefresh(c, profile.id);
    },
  });
  return {
    name: `FortiGate: ${profile.name ?? profile.id}`,
    pty,
    iconPath: new vscode.ThemeIcon('terminal'),
  };
}

/**
 * Commands typed into a terminal bypass staging, so the configuration shown in
 * the tree may be out of date once a terminal session ends. Offer to re-read
 * it if the tree is showing that device.
 */
async function offerRefresh(c: CommandContext, profileId: string): Promise<void> {
  if (c.sessions.activeProfile()?.id !== profileId) return;
  // No "already showing" guard: an ignored notification stays pending for as
  // long as it sits in the notification centre, which would mute every later
  // offer. VS Code replaces an identical notification instead of stacking it.
  const choice = await vscode.window.showInformationMessage(
    'The FortiGate terminal session has ended. If you changed the configuration there, ' +
      'refresh so the tree and pending changes are based on the current device state.',
    'Refresh Configuration',
  );
  if (choice === 'Refresh Configuration') {
    await vscode.commands.executeCommand('fortigate.refreshConfig');
  }
}

/**
 * The message of an error, raw. It can carry text from the device or from an
 * agent, so wrap it in `notificationSafe` before it goes into a notification.
 */
function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
