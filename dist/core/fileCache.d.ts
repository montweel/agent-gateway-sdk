export interface FileCache<T> {
    /** Parsed contents. Re-reads only when the file's mtime or size changed. */
    get(): T;
    /** Forget the cached value (call right after writing the file yourself). */
    invalidate(): void;
}
/**
 * In-memory cache for a small JSON file. A stat() per call is far cheaper than
 * reading and parsing on every request, and edits made by hand still apply live.
 * `parse` receives the file text, or null when the file does not exist.
 */
export declare function createFileCache<T>(filePath: string, parse: (text: string | null) => T): FileCache<T>;
