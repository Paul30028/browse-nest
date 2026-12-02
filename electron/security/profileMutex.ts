// ============================================================================
// BrowseNest Per-Profile Async Operation Mutex
// Strictly serializes launch, stop, seal, edit, rotate, and delete operations
// targeting the same profile ID to eliminate double-click & concurrent races.
// ============================================================================

export class KeyedAsyncMutex {
  private readonly queues = new Map<string, Promise<unknown>>();

  async runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.queues.get(key) ?? Promise.resolve();

    let releaseNext!: () => void;
    const currentTail = new Promise<void>((resolve) => {
      releaseNext = resolve;
    });

    const chainedTail = prev.then(
      () => currentTail,
      () => currentTail,
    );
    this.queues.set(key, chainedTail);

    await prev.catch(() => {});
    try {
      return await fn();
    } finally {
      releaseNext();
      if (this.queues.get(key) === chainedTail) {
        this.queues.delete(key);
      }
    }
  }
}
