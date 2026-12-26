"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createProxyApp = createProxyApp;
exports.createMcpApp = createMcpApp;
exports.createAdminApp = createAdminApp;
const utils_1 = require("./core/utils");
const host_1 = require("./host");
const mcpProxy_1 = require("./mcpProxy");
/** `start`: /api/* guarded and forwarded, discovery, and the phone approval pages. */
function createProxyApp(gateway) {
    const proxy = (0, host_1.createBaseApp)();
    proxy.use(gateway.discoveryRouter);
    proxy.use(gateway.approvalCallbackRouter);
    proxy.use("/api", gateway.agentGateway);
    // Reached only when a request was ALLOWED but no upstream is configured: refuse, never pretend.
    proxy.use("/api", (_req, res) => {
        (0, utils_1.sendError)(res, 503, "Service Unavailable", "No upstream target is configured. Set one in the admin console (Gateway Setup tab).");
    });
    proxy.use((_req, res) => {
        (0, utils_1.sendError)(res, 404, "Not Found", "Only /api/* is served by this gateway.");
    });
    proxy.use((err, _req, res, _next) => (0, utils_1.sendCaughtError)(res, err));
    return proxy;
}
/** `mcp-http`: the MCP endpoint and the phone approval pages. */
function createMcpApp(gateway, { mountPath, ...opts }) {
    const app = (0, host_1.createBaseApp)();
    app.use(gateway.approvalCallbackRouter);
    const mcpRouter = (0, mcpProxy_1.createMcpHttpProxy)(gateway, opts);
    app.use(mountPath, mcpRouter);
    // Path-prefix workspace routing: http://<host>:<port>/w/<slug><path>
    app.use(`/w/:slug${mountPath}`, mcpRouter);
    app.use((_req, res) => (0, utils_1.sendError)(res, 404, "Not Found", `The MCP endpoint is ${mountPath} (or /w/<workspace>${mountPath}).`));
    return app;
}
/** The admin API and the dashboard. `before` runs ahead of both. */
function createAdminApp(gateway, before) {
    const admin = (0, host_1.createBaseApp)();
    if (before)
        admin.use(before);
    (0, host_1.mountAdmin)(admin, gateway, process.env.NODE_ENV === "production");
    admin.get("/", (_req, res) => res.redirect("/agent-admin/"));
    admin.use((err, _req, res, _next) => (0, utils_1.sendCaughtError)(res, err));
    return admin;
}
