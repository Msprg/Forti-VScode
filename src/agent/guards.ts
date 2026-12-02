/**
 * Small state machines behind the agent service's safety glue, kept free of
 * `vscode` so they can be unit-tested: back-pressure for command-approval
 * dialogs, the binding of a queued diagnostic to the device session it was
 * requested for, and the wording of the "port is taken" warning.
 */

const DEFAULT_APPROVAL_TIMEOUT_MS = 60_000;
const DEFAULT_APPROVAL_COOLDOWN_MS = 30_000;

export interface ApprovalGateOptions {
  /**
   * Show the dialog for one command. Resolves true only on an explicit
   * approval; anything else (deny, Esc, closed window) is false.
   */
  prompt: (command: string, reason: string) => Promise<boolean>;
  /** Audit sink. Receives the outcome of every request, shown or not. */
  log?: (message: string) => void;
  /** An unanswered request is denied after this long, counted from the request. Default 60000. */
  timeoutMs?: number;
  /** After a denial or a timeout, requests are refused without a dialog for this long. Default 30000. */
  cooldownMs?: number;
  now?: () => number;
}

/**
 * Decides whether an agent's request for approval of a command reaches the
 * administrator at all.
 *
 * The dialog is modal and triggered by the agent, so without limits an agent
 * could keep the window locked behind a chain of dialogs, or keep asking
 * until a stray keystroke approves something. Hence:
 *  - at most one dialog on screen and one request waiting behind it; any
 *    further request is refused at once;
 *  - after a denial or a timeout, every request is refused without a dialog
 *    for `cooldownMs`. A request already waiting is refused, too: "no" to one
 *    command is not an invitation to ask about the next.
 *
 * VS Code cannot close a dialog, so one that timed out may stay open. It keeps
 * occupying the "on screen" slot until it is dismissed, and whatever is
 * clicked on it then is ignored.
 */
export class ApprovalGate {
  private readonly timeoutMs: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  /** Requests whose turn has not finished: the one on screen plus those waiting. */
  private outstanding = 0;
  private cooldownUntil = 0;
  private chain: Promise<unknown> = Promise.resolve();
  private disposed = false;

  constructor(private readonly options: ApprovalGateOptions) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS;
    this.cooldownMs = options.cooldownMs ?? DEFAULT_APPROVAL_COOLDOWN_MS;
    this.now = options.now ?? Date.now;
  }

  /** Refuse everything from now on; pending requests resolve false as their turn comes. */
  dispose(): void {
    this.disposed = true;
  }

  request(command: string, reason: string): Promise<boolean> {
    const shown = JSON.stringify(command);
    if (this.disposed) return Promise.resolve(false);
    if (this.now() < this.cooldownUntil) {
      this.log(`approval refused without asking (a request was denied or expired less than ${Math.round(this.cooldownMs / 1000)} s ago): ${shown}`);
      return Promise.resolve(false);
    }
    if (this.outstanding >= 2) {
      this.log(`approval refused without asking (one request is on screen and one is waiting): ${shown}`);
      return Promise.resolve(false);
    }

    this.outstanding++;
    const deadline = this.now() + this.timeoutMs;
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const settle = (approved: boolean, how: string, cooldown: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (cooldown) this.cooldownUntil = this.now() + this.cooldownMs;
        this.log(`approval ${how}: ${shown}`);
        resolve(approved);
      };
      const timer = setTimeout(() => settle(false, 'timed out (denied)', true), this.timeoutMs);
      const turn = async (): Promise<void> => {
        try {
          if (settled) return;
          if (this.disposed) return settle(false, 'refused (agent access is shutting down)', false);
          if (this.now() < this.cooldownUntil) {
            return settle(false, 'refused without asking (the previous request was denied or expired)', false);
          }
          if (this.now() >= deadline) return settle(false, 'timed out (denied)', true);
          let approved = false;
          try {
            approved = (await this.options.prompt(command, reason)) === true;
          } catch {
            return settle(false, 'failed (denied)', true);
          }
          if (settled) {
            this.log(`approval answer ignored (the request had expired): ${shown}`);
            return;
          }
          if (this.disposed) return settle(false, 'refused (agent access is shutting down)', false);
          settle(approved, approved ? 'granted' : 'denied', !approved);
        } finally {
          this.outstanding--;
        }
      };
      this.chain = this.chain.then(turn, turn);
    });
  }

  private log(message: string): void {
    try {
      this.options.log?.(message);
    } catch {
      /* a broken log sink must not approve or block anything */
    }
  }
}

/**
 * Remembers, for every diagnostic handed to the (serialising) runner, which
 * device session was active when the agent asked for it.
 *
 * The runner executes strictly in request order and knows nothing about
 * sessions; it calls back for a connection, and then to run the command, some
 * time later. By then the administrator may have switched devices. Entries
 * leave the ledger when their request settles, so the oldest entry is the
 * request the runner is working on, and `current()` tells the callback which
 * session that request belongs to.
 */
export class RequestLedger<S> {
  private readonly entries: Array<{ session: S }> = [];

  /** Record a request made while `session` was active; the entry is dropped when `work` settles. */
  track<T>(session: S, start: () => Promise<T>): Promise<T> {
    const entry = { session };
    this.entries.push(entry);
    const drop = (): void => {
      const i = this.entries.indexOf(entry);
      if (i >= 0) this.entries.splice(i, 1);
    };
    let work: Promise<T>;
    try {
      work = start();
    } catch (err) {
      drop();
      return Promise.reject(err);
    }
    return work.then(
      (value) => {
        drop();
        return value;
      },
      (err) => {
        drop();
        throw err;
      },
    );
  }

  /** The session of the request being executed, or undefined if nothing is outstanding. */
  current(): S | undefined {
    return this.entries[0]?.session;
  }

  get size(): number {
    return this.entries.length;
  }
}

/**
 * Why the agent server did not start on a taken port. Deliberately does not
 * claim to know who holds the port: it may be another VS Code window, or any
 * other local program, and in both cases agents registered for this port are
 * not served by this window.
 */
export function portInUseMessage(port: number): string {
  return (
    `port ${port} on 127.0.0.1 is already in use — by another VS Code window serving agents, ` +
    'or by another program. Agents configured for this port are NOT talking to this window.'
  );
}
