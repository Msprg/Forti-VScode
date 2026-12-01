/** Minimal stand-in for the parts of the `vscode` API that unit-tested modules touch. */

export class Disposable {
  constructor(private readonly fn: () => void) {}
  dispose(): void {
    this.fn();
  }
}

export class EventEmitter<T> {
  private listeners: Array<(e: T) => void> = [];

  readonly event = (listener: (e: T) => void): Disposable => {
    this.listeners.push(listener);
    return new Disposable(() => {
      this.listeners = this.listeners.filter((l) => l !== listener);
    });
  };

  fire(e: T): void {
    for (const l of this.listeners.slice()) l(e);
  }

  dispose(): void {
    this.listeners = [];
  }
}

/** Just enough of `vscode.Uri` for building and parsing `fortigate://` URIs. */
export class Uri {
  private constructor(
    readonly scheme: string,
    readonly authority: string,
    readonly path: string,
  ) {}

  static parse(value: string): Uri {
    const m = /^([^:]+):\/\/([^/]*)(\/.*)?$/.exec(value);
    if (!m) throw new Error(`Unsupported URI in vscode stub: ${value}`);
    // Like VS Code, components are stored percent-decoded.
    return new Uri(m[1], decodeURIComponent(m[2]), decodeURIComponent(m[3] ?? ''));
  }
}
