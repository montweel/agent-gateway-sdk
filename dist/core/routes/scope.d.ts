import type { Request, Response } from "express";
import type { GatewayContext } from "../context";
import type { AuthenticatedRequest } from "../types";
import type { Workspace } from "../workspaces";
/** undefined = response already sent (unknown workspace). null = all workspaces. */
export declare function readScope(ctx: GatewayContext, req: Request, res: Response): Workspace | null | undefined;
/** undefined = response already sent. */
export declare function requireWorkspace(ctx: GatewayContext, req: Request, res: Response): Workspace | undefined;
export declare function actorOf(req: AuthenticatedRequest): string;
/** 402 with the same `proRequired` marker the dashboard already understands (+ `agencyRequired` for Agency-only). */
export declare function sendLicenseRequired(res: Response, feature: string, message: string, agency?: boolean): void;
