import type { Router } from "express";
import type { GatewayContext } from "../context";
/**
 *   GET  /compliance/templates          built-in industry templates + the active one
 *   POST /compliance/apply-template     { template, includeRules?, frameworks?, redactKeys? } (admin)
 *                                       merges the template's redact keys into audit.redactKeys and,
 *                                       with includeRules, adds its REQUIRE_APPROVAL rules to the
 *                                       selected workspace without overriding existing decisions
 *   GET  /audit/export-pack             Auditor Evidence Pack (Pro): ?format=report|json&from&to&agentName&endUser
 */
export declare function registerComplianceRoutes(router: Router, ctx: GatewayContext): void;
