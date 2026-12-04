import type { Router } from "express";
import type { GatewayContext } from "../context";
/** Routes reachable WITHOUT a session: status, first-boot setup, login. */
export declare function registerPublicAuthRoutes(router: Router, ctx: GatewayContext): void;
/** Routes for any signed-in user: logout and change-password. */
export declare function registerSelfServiceRoutes(router: Router, ctx: GatewayContext): void;
