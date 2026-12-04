/**
 * Tamper-evident install-state files that live OUTSIDE logs.db, so deleting the database
 * never resets the trial clock or drops the active license.
 *
 *   ~/.montweel/anchor.json   machine-level anchor: { firstSeenAt, hmac }
 *   <dbDir>/mont-state.json     { firstSeenAt, licenseKey?, hmac }
 *
 * The HMAC is keyed from os.hostname() + os.platform(), so a copied file from another
 * machine fails verification. This is tamper-EVIDENT, not tamper-proof: the key derivation
 * is in the source. It stops casual edits and deleting logs.db, not a determined attacker.
 */
export type AnchorRead = {
    state: "missing";
} | {
    state: "tampered";
} | {
    state: "ok";
    firstSeenAt: number;
    licenseKey?: string;
    trialKeyHash?: string;
};
export interface InstallState {
    firstSeenAt: number;
    licenseKey?: string;
    /**
     * SHA-256 of the one free 90-day trial key this machine has claimed. Its presence is the
     * "trialKeyClaimed" flag: any other trial key is refused, so trial keys cannot be stacked.
     */
    trialKeyHash?: string;
}
export declare function defaultAnchorPath(): string;
export declare function readStateFile(file: string): AnchorRead;
/** Best-effort write: a read-only home directory must never stop the gateway from booting. */
export declare function writeStateFile(file: string, state: InstallState): void;
