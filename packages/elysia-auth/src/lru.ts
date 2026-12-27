/**
 * Least recently used map bounded in size. `Map` keeps insertion order, so re-inserting an entry on
 * every read moves it to the end and the first key is always the least recently used one.
 */
export class LruCache<Key, Value> {
  readonly #entries = new Map<Key, Value>();
  readonly maxEntries: number;

  constructor(maxEntries: number) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) throw new RangeError("maxEntries must be a positive integer");
    this.maxEntries = maxEntries;
  }

  get size(): number {
    return this.#entries.size;
  }

  get(key: Key): Value | undefined {
    if (!this.#entries.has(key)) return undefined;
    // `has()` above: the key is present, even when `Value` itself allows undefined.
    const value = this.#entries.get(key) as Value;
    this.#entries.delete(key);
    this.#entries.set(key, value);
    return value;
  }

  set(key: Key, value: Value): void {
    this.#entries.delete(key);
    this.#entries.set(key, value);
    while (this.#entries.size > this.maxEntries) {
      const oldest = this.#entries.keys().next();
      if (oldest.done) break;
      this.#entries.delete(oldest.value);
    }
  }

  delete(key: Key): void {
    this.#entries.delete(key);
  }

  /** Deletes every entry whose key satisfies `match`. */
  deleteWhere(match: (key: Key) => boolean): void {
    // Deleting the current key while iterating a Map is safe: iteration goes on with the next one.
    for (const key of this.#entries.keys()) if (match(key)) this.#entries.delete(key);
  }

  clear(): void {
    this.#entries.clear();
  }
}
