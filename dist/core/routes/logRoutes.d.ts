import type { Request, Router } from "express";
import type { GatewayContext } from "../context";
/** How the analytics "top agents" table labels a row with no user agent; the user_agent filter accepts it too. */
export declare const UNKNOWN_AGENT_LABEL = "Unknown Agent";
/**
 * Audit log filters shared by GET /logs and GET /logs/export.csv, so the CSV always holds
 * exactly the rows the dashboard shows. Returns SQL starting with " AND ..." (or empty).
 *   status, method          exact (case-insensitive)
 *   search                  path contains
 *   path                    path equals (e.g. from an analytics row)
 *   action_id               the approval / request id (#736 in Telegram and Pending Approvals)
 *   user_agent              exact, as labelled in analytics (UNKNOWN_AGENT_LABEL = none recorded)
 *   from, to                ISO timestamps
 *   shadow=1                only requests forwarded although a rule would have stopped them
 *                           (SHADOW_* rules and monitor mode)
 *   unknown=1               only calls that matched no rule (default deny; forwarded in monitor mode)
 */
export declare function logFilterSql(query: Request["query"]): {
    sql: string;
    params: unknown[];
};
/** Audit log listing and traffic analytics. */
export declare function registerLogRoutes(router: Router, ctx: GatewayContext): void;
