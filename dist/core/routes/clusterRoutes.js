"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.registerClusterRoutes = registerClusterRoutes;
const startedAt = new Date(Date.now() - process.uptime() * 1000).toISOString();
/** GET /cluster: the worker processes and their health (any signed-in user). */
function registerClusterRoutes(router, ctx) {
    router.get("/cluster", (_req, res) => {
        const single = { enabled: false, workers: 1, ready: 1, primaryPid: process.pid, startedAt, scheduling: null, list: [] };
        res.json(ctx.cluster?.() ?? single);
    });
}
