import type { Express } from "express";
import type { Server } from "http";
import type { AgentGateway } from "./gateway";
export declare const DASHBOARD_DIST: string;
export declare function allowedCorsOrigins(isProduction: boolean): string[];
/** Security headers and proxy trust shared by every listener. */
export declare function createBaseApp(): Express;
/** Admin API (always before the gateway so it is never intercepted) and the dashboard. */
export declare function mountAdmin(app: Express, gateway: AgentGateway, isProduction: boolean): void;
export declare function listen(app: Express, port: number, host: string, label: string): Promise<Server>;
/** Close servers and the database cleanly on Ctrl+C / SIGTERM; force exit after 10 s. */
export declare function installShutdown(servers: Server[], gateway: AgentGateway): void;
