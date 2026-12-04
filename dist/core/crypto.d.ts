/** Thrown when too many password hashes are already running. Routes answer 429. */
export declare class ScryptBusyError extends Error {
    constructor();
}
export declare function hashPassword(password: string): Promise<string>;
export declare function verifyPassword(password: string, storedHash: string): Promise<boolean>;
export declare function verifyAgainstDummy(password: string): Promise<void>;
export declare function safeEqualStrings(a: string, b: string): boolean;
export declare function sha256Hex(value: string): string;
export declare function randomHex(bytes: number): string;
export declare function generateTemporaryPassword(): string;
/** `length` random characters from a base62 alphabet, unbiased via randomInt. */
export declare function randomBase62(length: number): string;
/** AES-256-GCM. Output is "iv:authTag:ciphertext", each part hex. `keyHex` is 32 bytes (64 hex chars). */
export declare function encryptPayload(plaintext: string, keyHex: string): string;
/** Throws if the payload was tampered with or the key is wrong (GCM authentication fails). */
export declare function decryptPayload(payload: string, keyHex: string): string;
