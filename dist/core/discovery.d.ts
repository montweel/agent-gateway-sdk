import type { Router } from "express";
import type { GatewayContext } from "./context";
/** Public discovery manifest: GET /.well-known/agent.json */
export declare function createDiscoveryRouter(ctx: GatewayContext): Router;
