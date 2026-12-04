import type { NextFunction, Request, Response } from "express";
import type { AuthenticatedRequest, AuthUser } from "./types";
import type { Db } from "./db";
import type { ConfigStore } from "./config";
import type { Limiters } from "./rateLimit";
import type { LicenseService } from "./license";
import type { UserCountCache } from "./userCount";
export interface ResolvedAuth {
    user: AuthUser | null;
    sessionTokenHash?: string;
    needsSetup: boolean;
    ssoActive: boolean;
    configCorrupted: boolean;
    /** Set when too many wrong static tokens came from this client. */
    locked?: {
        retryAfterSec: number;
    };
}
export interface AuthService {
    createSession(userId: number): Promise<string>;
    resolveRequestAuth(req: Request): Promise<ResolvedAuth>;
    /** Express middleware: authenticates, enforces password reset and viewer read-only rules. */
    middleware(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void>;
    /** Sends 403 and returns false when the caller is not an admin. */
    requireAdmin(req: AuthenticatedRequest, res: Response): boolean;
}
export declare function createAuthService(db: Db, config: ConfigStore, userCount: UserCountCache, limiters: Limiters, license: LicenseService): AuthService;
