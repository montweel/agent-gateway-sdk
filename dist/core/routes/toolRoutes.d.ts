import type { Router } from "express";
import type { GatewayContext } from "../context";
/**
 * MCP tool pins (every plan; shared by all workspaces, because a tool belongs to its server):
 *   GET  /tools                          every known tool with its status, findings and current reason
 *   GET  /tools/diff?serverId=&toolName= pinned vs offered definition, leaf by leaf
 *   POST /tools/approve                  { serverId, toolName, hash }   (admin) trust exactly that definition
 */
export declare function registerToolRoutes(router: Router, ctx: GatewayContext): void;
