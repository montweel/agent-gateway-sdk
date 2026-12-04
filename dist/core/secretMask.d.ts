/**
 * Credentials are write-only through the admin API: responses carry a mask, never the value.
 *
 *   maskSecret("123456789:AAH...xyz9") -> "••••••••xyz9"   (last 4 kept so admins can tell which one is set)
 *   isMasked(v)                         a value that starts with the mask is "unchanged": saving it back
 *                                       keeps the stored secret instead of overwriting it with bullets
 *
 * Admins who need the real value (e.g. to copy a gateway-generated signing secret into the receiving
 * system) ask for it explicitly with GET /secrets/:field, admin only, never cached.
 */
export declare const SECRET_MASK = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
export declare function maskSecret(value: string): string;
export declare function isMasked(value: unknown): boolean;
/** A URL reduced to its origin, for viewers: "https://hooks.zapier.com/••••••••". */
export declare function maskUrl(value: string): string;
