import type { Router } from "express";
import type { GatewayContext } from "../context";
/**
 *   GET  /audit/verify          walks the hash-chained audit ledger and proves it was not modified
 *                               (Pro / Agency). Seals any rows written in the last moment first.
 *   GET  /audit/head            the current chain head (any user; write it down / it is in the digest)
 *   GET  /audit/digest          last 24h in one plain-English sentence: requests, risky calls blocked,
 *                               estimated money prevented, approvals pending (local SQL only, no LLM)
 *   POST /simulate/history      { limit?: 1-5000, rules?: <candidate rules> } -> what the last N recorded
 *                               requests would have done under these rules (current rules when omitted)
 */
export declare function registerAuditRoutes(router: Router, ctx: GatewayContext): void;
