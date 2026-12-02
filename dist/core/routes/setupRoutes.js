"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.registerSetupRoutes = registerSetupRoutes;
const crypto_1 = require("../crypto");
const utils_1 = require("../utils");
const presets_1 = require("../presets");
const settingsStore_1 = require("../settingsStore");
const operatingMode_1 = require("../operatingMode");
const responseGuard_1 = require("../responseGuard");
const scope_1 = require("./scope");
const notify_1 = require("../notify");
const secretMask_1 = require("../secretMask");
/**
 * No-Code Setup wizard API.
 *
 *   GET  /setup                    everything the wizard shows
 *   POST /setup                    partial update (only the fields sent are changed)
 *   POST /setup/test-notification  sends a sample notice to every enabled channel
 *
 * Storage: listen port, public URL, notification channels and the rollback webhook live in
 * SQLite (system_settings). Upstream URL and global rate limit stay in config.json, which is
 * the single source of truth the interceptor already reads on every request; the wizard
 * writes them through the same validated config store as the Settings tab.
 */
const SLACK_PREFIX = "https://hooks.slack.com/";
const TELEGRAM_TOKEN = /^\d{5,15}:[A-Za-z0-9_-]{30,64}$/;
const TELEGRAM_CHAT = /^(?:-?\d{1,20}|@[A-Za-z0-9_]{5,64})$/;
/**
 * What the browser may see. Credentials are masked for EVERY role (the Slack incoming-webhook URL
 * is one: its path is the secret). Viewers also get the custom / rollback webhook URLs reduced to
 * their origin, since those can carry tokens in the query string.
 */
function viewForRole(s, isAdmin) {
    return {
        ...s,
        notifications: {
            slack: {
                ...s.notifications.slack,
                webhookUrl: (0, secretMask_1.maskSecret)(s.notifications.slack.webhookUrl),
                botToken: (0, secretMask_1.maskSecret)(s.notifications.slack.botToken),
                appToken: (0, secretMask_1.maskSecret)(s.notifications.slack.appToken),
            },
            telegram: { ...s.notifications.telegram, botToken: (0, secretMask_1.maskSecret)(s.notifications.telegram.botToken) },
            webhook: {
                ...s.notifications.webhook,
                url: isAdmin ? s.notifications.webhook.url : (0, secretMask_1.maskUrl)(s.notifications.webhook.url),
                secret: (0, secretMask_1.maskSecret)(s.notifications.webhook.secret),
            },
        },
        rollback: { url: isAdmin ? s.rollback.url : (0, secretMask_1.maskUrl)(s.rollback.url), secret: (0, secretMask_1.maskSecret)(s.rollback.secret) },
    };
}
/** Fields GET /secrets/:field may reveal to an administrator. */
const REVEALABLE = {
    "telegram.botToken": (ctx) => ctx.settings.get().notifications.telegram.botToken,
    "slack.webhookUrl": (ctx) => ctx.settings.get().notifications.slack.webhookUrl,
    "slack.botToken": (ctx) => ctx.settings.get().notifications.slack.botToken,
    "slack.appToken": (ctx) => ctx.settings.get().notifications.slack.appToken,
    "webhook.secret": (ctx) => ctx.settings.get().notifications.webhook.secret,
    "rollback.secret": (ctx) => ctx.settings.get().rollback.secret,
    "sso.sharedSecret": (ctx) => ctx.config.load().ssoSharedSecret,
};
function checkPublicBaseUrl(v) {
    if (typeof v !== "string")
        return { ok: false, message: "publicBaseUrl must be a string." };
    const trimmed = v.trim().replace(/\/+$/, "");
    if (trimmed === "")
        return { ok: true, value: "" };
    let u;
    try {
        u = new URL(trimmed);
    }
    catch {
        return { ok: false, message: "publicBaseUrl must be a full URL like https://gateway.example.com" };
    }
    if (u.protocol !== "https:" && u.protocol !== "http:")
        return { ok: false, message: "publicBaseUrl must start with https:// (or http:// for local testing)." };
    if (u.username || u.password)
        return { ok: false, message: "publicBaseUrl must not contain credentials." };
    if (u.search || u.hash)
        return { ok: false, message: "publicBaseUrl must not contain a query string or fragment." };
    return { ok: true, value: trimmed };
}
const SLACK_BOT_TOKEN = /^xoxb-[A-Za-z0-9-]{10,200}$/;
const SLACK_APP_TOKEN = /^xapp-[A-Za-z0-9-]{10,200}$/;
const SLACK_CHANNEL = /^[CGD][A-Z0-9]{6,20}$/;
const SLACK_USER = /^[UW][A-Z0-9]{6,20}$/;
function checkApprovers(v, idPattern, message) {
    if (typeof v !== "string" || v.length > 2000)
        return { ok: false, message };
    const ids = v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!ids.every((id) => idPattern.test(id)))
        return { ok: false, message };
    return { ok: true, value: ids.join(", ") };
}
function checkSecret(v, field) {
    if (typeof v !== "string" || v.length > 256)
        return { ok: false, message: `${field} must be a string of at most 256 characters.` };
    return { ok: true, value: v.trim() };
}
function registerSetupRoutes(router, ctx) {
    const { config: configStore, settings, notifier, port } = ctx;
    function snapshot(isAdmin) {
        const cfg = configStore.load();
        return {
            gateway: { targetUrl: cfg.targetUrl, rateLimitPerMinute: cfg.rateLimitPerMinute, gatewayPort: port },
            settings: viewForRole(settings.get(), isAdmin),
            callbackPathPrefix: "/_mont/approvals",
            bridges: ctx.bridges.status(),
            emergency: ctx.emergency.current(),
            withinBusinessHours: (0, operatingMode_1.isWithinBusinessHours)(settings.peek().schedule, settings.peek().timezone),
            // What the phone-approval section may offer on this plan (Approve / Reject is every tier).
            phoneApprovals: (() => {
                const l = ctx.license.current();
                return { tier: l.tier, maxChannels: l.features.maxPhoneApprovalChannels, editAndApprove: l.features.payloadPatching };
            })(),
        };
    }
    /**
     * The real value of one stored credential, for the dashboard's Show / Copy buttons. Admin only;
     * responses are never cached (the admin router sets Cache-Control: no-store).
     */
    router.get("/secrets/:field", (req, res) => {
        if (req.user?.role !== "admin") {
            (0, utils_1.sendError)(res, 403, "Forbidden", "Only administrators can reveal stored credentials.");
            return;
        }
        const field = String(req.params.field);
        const read = Object.prototype.hasOwnProperty.call(REVEALABLE, field) ? REVEALABLE[field] : undefined;
        if (!read) {
            (0, utils_1.sendError)(res, 404, "Not Found", `Unknown credential "${field}". Use one of: ${Object.keys(REVEALABLE).join(", ")}.`);
            return;
        }
        res.json({ field, value: read(ctx) });
    });
    // ---- Starter policy packs ----
    router.get("/setup/presets", (_req, res) => {
        res.json(presets_1.POLICY_PRESETS.map((p) => ({ id: p.id, name: p.name, summary: p.summary, highlights: p.highlights, rules: p.rules })));
    });
    /** Body: { mode: "merge" | "replace" }. merge keeps your other rules; pack rules win on the same key. */
    router.post("/setup/presets/:id/apply", async (req, res) => {
        if (req.user?.role !== "admin") {
            (0, utils_1.sendError)(res, 403, "Forbidden", "Only administrators can install policy packs.");
            return;
        }
        const preset = (0, presets_1.findPreset)(String(req.params.id));
        if (!preset) {
            (0, utils_1.sendError)(res, 404, "Not Found", `No policy pack "${String(req.params.id)}". Use one of: ${presets_1.POLICY_PRESETS.map((p) => p.id).join(", ")}.`);
            return;
        }
        const mode = req.body?.mode ?? "merge";
        if (mode !== "merge" && mode !== "replace") {
            (0, utils_1.sendError)(res, 400, "Bad Request", 'mode must be "merge" or "replace".');
            return;
        }
        // Installed into the workspace selected in the dashboard (default = rules.json).
        const ws = (0, scope_1.requireWorkspace)(ctx, req, res);
        if (!ws)
            return;
        try {
            const result = (0, presets_1.applyPreset)(ctx.workspaces.rules(ws.id), preset, mode);
            await ctx.workspaces.saveRules(ws.id, result.rules);
            res.json({ success: true, preset: preset.id, mode, workspace: ws.slug, added: result.added, replaced: result.replaced, rules: result.rules });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Failed to apply policy pack", err, "Could not save the rules.");
        }
    });
    router.get("/setup", (req, res) => {
        try {
            res.json(snapshot(req.user?.role === "admin"));
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Setup error", err, "Could not load the gateway setup.");
        }
    });
    router.post("/setup", async (req, res) => {
        if (req.user?.role !== "admin") {
            (0, utils_1.sendError)(res, 403, "Forbidden", "Only administrators can change the gateway setup.");
            return;
        }
        const body = req.body;
        if (typeof body !== "object" || body === null || Array.isArray(body)) {
            (0, utils_1.sendError)(res, 400, "Bad Request", "Body must be a JSON object.");
            return;
        }
        const input = body;
        const cfg = configStore.load();
        const nextCfg = { ...cfg };
        const next = settings.get();
        const fail = (message) => (0, utils_1.sendError)(res, 400, "Bad Request", message);
        // ---- config.json fields ----
        if (input.targetUrl !== undefined) {
            if (typeof input.targetUrl !== "string")
                return fail("targetUrl must be a string.");
            const parsed = (0, utils_1.parseTargetUrl)(input.targetUrl, port);
            if (!parsed.ok)
                return fail(parsed.message);
            nextCfg.targetUrl = parsed.url;
        }
        if (input.rateLimitPerMinute !== undefined) {
            const n = input.rateLimitPerMinute;
            if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 1000000) {
                return fail("rateLimitPerMinute must be a whole number from 1 to 1,000,000.");
            }
            nextCfg.rateLimitPerMinute = n;
        }
        // ---- SQLite settings ----
        if (input.listenPort !== undefined) {
            const p = input.listenPort;
            if (p !== null && (typeof p !== "number" || !Number.isInteger(p) || p < 1 || p > 65535)) {
                return fail("listenPort must be null or a whole number from 1 to 65535.");
            }
            next.listenPort = p;
        }
        if (input.publicBaseUrl !== undefined) {
            const c = checkPublicBaseUrl(input.publicBaseUrl);
            if (!c.ok)
                return fail(c.message);
            next.publicBaseUrl = c.value;
        }
        const n = input.notifications;
        if (n !== undefined) {
            if (typeof n !== "object" || n === null)
                return fail("notifications must be an object.");
            if (n.slack) {
                if (n.slack.enabled !== undefined) {
                    if (typeof n.slack.enabled !== "boolean")
                        return fail("notifications.slack.enabled must be true or false.");
                    next.notifications.slack.enabled = n.slack.enabled;
                }
                // A masked value sent back unchanged (the dashboard re-posts the form) keeps the stored credential.
                if (n.slack.webhookUrl !== undefined && !(0, secretMask_1.isMasked)(n.slack.webhookUrl)) {
                    const url = typeof n.slack.webhookUrl === "string" ? n.slack.webhookUrl.trim() : null;
                    if (url === null || (url !== "" && !url.startsWith(SLACK_PREFIX)) || url.length > 500) {
                        return fail(`The Slack webhook URL must start with ${SLACK_PREFIX}`);
                    }
                    next.notifications.slack.webhookUrl = url;
                }
                if (n.slack.mode !== undefined) {
                    if (n.slack.mode !== "webhook" && n.slack.mode !== "socket")
                        return fail('notifications.slack.mode must be "webhook" or "socket".');
                    next.notifications.slack.mode = n.slack.mode;
                }
                if (n.slack.botToken !== undefined && !(0, secretMask_1.isMasked)(n.slack.botToken)) {
                    const t = typeof n.slack.botToken === "string" ? n.slack.botToken.trim() : null;
                    if (t === null || (t !== "" && !SLACK_BOT_TOKEN.test(t)))
                        return fail("The Slack bot token must start with xoxb-.");
                    next.notifications.slack.botToken = t;
                }
                if (n.slack.appToken !== undefined && !(0, secretMask_1.isMasked)(n.slack.appToken)) {
                    const t = typeof n.slack.appToken === "string" ? n.slack.appToken.trim() : null;
                    if (t === null || (t !== "" && !SLACK_APP_TOKEN.test(t)))
                        return fail("The Slack app-level token must start with xapp-.");
                    next.notifications.slack.appToken = t;
                }
                if (n.slack.channelId !== undefined) {
                    const c = typeof n.slack.channelId === "string" ? n.slack.channelId.trim() : null;
                    if (c === null || (c !== "" && !SLACK_CHANNEL.test(c)))
                        return fail("The Slack channel id looks like C0123ABCD (copy it from the channel's details).");
                    next.notifications.slack.channelId = c;
                }
                if (n.slack.approverIds !== undefined) {
                    const a = checkApprovers(n.slack.approverIds, SLACK_USER, "Slack approver ids look like U0123ABCD, separated by commas.");
                    if (!a.ok)
                        return fail(a.message);
                    next.notifications.slack.approverIds = a.value;
                }
            }
            if (n.telegram) {
                if (n.telegram.enabled !== undefined) {
                    if (typeof n.telegram.enabled !== "boolean")
                        return fail("notifications.telegram.enabled must be true or false.");
                    next.notifications.telegram.enabled = n.telegram.enabled;
                }
                if (n.telegram.botToken !== undefined && !(0, secretMask_1.isMasked)(n.telegram.botToken)) {
                    const t = typeof n.telegram.botToken === "string" ? n.telegram.botToken.trim() : null;
                    if (t === null || (t !== "" && !TELEGRAM_TOKEN.test(t)))
                        return fail("The Telegram bot token looks wrong (expected 123456789:ABC...).");
                    next.notifications.telegram.botToken = t;
                }
                if (n.telegram.chatId !== undefined) {
                    const c = typeof n.telegram.chatId === "string" ? n.telegram.chatId.trim() : null;
                    if (c === null || (c !== "" && !TELEGRAM_CHAT.test(c)))
                        return fail("The Telegram chat id must be a number (e.g. -1001234567890) or @channelname.");
                    next.notifications.telegram.chatId = c;
                }
                if (n.telegram.mode !== undefined) {
                    if (n.telegram.mode !== "polling" && n.telegram.mode !== "links")
                        return fail('notifications.telegram.mode must be "polling" or "links".');
                    next.notifications.telegram.mode = n.telegram.mode;
                }
                if (n.telegram.approverIds !== undefined) {
                    const a = checkApprovers(n.telegram.approverIds, /^\d{1,15}$/, "Telegram approver ids are numeric user ids, separated by commas.");
                    if (!a.ok)
                        return fail(a.message);
                    next.notifications.telegram.approverIds = a.value;
                }
            }
            if (n.webhook) {
                if (n.webhook.enabled !== undefined) {
                    if (typeof n.webhook.enabled !== "boolean")
                        return fail("notifications.webhook.enabled must be true or false.");
                    next.notifications.webhook.enabled = n.webhook.enabled;
                }
                if (n.webhook.url !== undefined && !(0, secretMask_1.isMasked)(n.webhook.url) && !String(n.webhook.url).endsWith(`/${secretMask_1.SECRET_MASK}`)) {
                    if (typeof n.webhook.url !== "string")
                        return fail("notifications.webhook.url must be a string.");
                    const parsed = (0, utils_1.parseTargetUrl)(n.webhook.url, port);
                    if (!parsed.ok)
                        return fail(`Webhook URL: ${parsed.message.replace(/^targetUrl/, "The URL")}`);
                    next.notifications.webhook.url = parsed.url;
                }
                if (n.webhook.secret !== undefined && !(0, secretMask_1.isMasked)(n.webhook.secret)) {
                    const s = checkSecret(n.webhook.secret, "notifications.webhook.secret");
                    if (!s.ok)
                        return fail(s.message);
                    next.notifications.webhook.secret = s.value;
                }
            }
        }
        if (input.rollback !== undefined) {
            if (typeof input.rollback !== "object" || input.rollback === null)
                return fail("rollback must be an object.");
            if (input.rollback.url !== undefined && !(0, secretMask_1.isMasked)(input.rollback.url) && !String(input.rollback.url).endsWith(`/${secretMask_1.SECRET_MASK}`)) {
                if (typeof input.rollback.url !== "string")
                    return fail("rollback.url must be a string.");
                const parsed = (0, utils_1.parseTargetUrl)(input.rollback.url, port);
                if (!parsed.ok)
                    return fail(`Rollback URL: ${parsed.message.replace(/^targetUrl/, "The URL")}`);
                next.rollback.url = parsed.url;
            }
            if (input.rollback.secret !== undefined && !(0, secretMask_1.isMasked)(input.rollback.secret)) {
                const s = checkSecret(input.rollback.secret, "rollback.secret");
                if (!s.ok)
                    return fail(s.message);
                next.rollback.secret = s.value;
            }
        }
        if (input.privacy !== undefined) {
            if (typeof input.privacy !== "object" || input.privacy === null)
                return fail("privacy must be an object.");
            for (const k of ["redactEmails", "redactPhones"]) {
                const v = input.privacy[k];
                if (v === undefined)
                    continue;
                if (typeof v !== "boolean")
                    return fail(`privacy.${k} must be true or false.`);
                next.privacy[k] = v;
            }
        }
        if (input.timezone !== undefined) {
            if (!(0, settingsStore_1.isValidTimeZone)(input.timezone))
                return fail('timezone must be an IANA time zone such as "Europe/London" or "America/New_York".');
            next.timezone = input.timezone;
        }
        if (input.schedule !== undefined) {
            const sc = input.schedule;
            if (typeof sc !== "object" || sc === null)
                return fail("schedule must be an object.");
            if (sc.enabled !== undefined) {
                if (typeof sc.enabled !== "boolean")
                    return fail("schedule.enabled must be true or false.");
                next.schedule.enabled = sc.enabled;
            }
            if (sc.days !== undefined) {
                if (!Array.isArray(sc.days) || !sc.days.every((d) => Number.isInteger(d) && d >= 0 && d <= 6)) {
                    return fail("schedule.days must be a list of weekdays 0-6 (0 = Sunday).");
                }
                next.schedule.days = [...new Set(sc.days)].sort();
            }
            for (const k of ["start", "end"]) {
                if (sc[k] === undefined)
                    continue;
                if (typeof sc[k] !== "string" || !settingsStore_1.HHMM.test(sc[k]))
                    return fail(`schedule.${k} must be a time like "09:00".`);
                next.schedule[k] = sc[k];
            }
            if (next.schedule.enabled && next.schedule.days.length === 0)
                return fail("Pick at least one business day, or turn business hours off.");
        }
        if (input.alerts !== undefined) {
            const al = input.alerts;
            if (typeof al !== "object" || al === null)
                return fail("alerts must be an object.");
            if (al.enabled !== undefined) {
                if (typeof al.enabled !== "boolean")
                    return fail("alerts.enabled must be true or false.");
                next.alerts.enabled = al.enabled;
            }
            if (al.burstThreshold !== undefined) {
                if (!Number.isInteger(al.burstThreshold) || al.burstThreshold < 1 || al.burstThreshold > 100000) {
                    return fail("alerts.burstThreshold must be a whole number from 1 to 100000.");
                }
                next.alerts.burstThreshold = al.burstThreshold;
            }
            if (al.burstWindowMinutes !== undefined) {
                if (!Number.isInteger(al.burstWindowMinutes) || al.burstWindowMinutes < 1 || al.burstWindowMinutes > 1440) {
                    return fail("alerts.burstWindowMinutes must be a whole number from 1 to 1440.");
                }
                next.alerts.burstWindowMinutes = al.burstWindowMinutes;
            }
            if (al.digestHour !== undefined) {
                if (al.digestHour !== null && (!Number.isInteger(al.digestHour) || al.digestHour < 0 || al.digestHour > 23)) {
                    return fail("alerts.digestHour must be null (off) or an hour 0-23.");
                }
                next.alerts.digestHour = al.digestHour;
            }
        }
        if (input.responseGuard !== undefined) {
            const rg = (0, responseGuard_1.validateResponseGuard)(input.responseGuard, next.responseGuard);
            if (!rg.ok)
                return fail(rg.message);
            next.responseGuard = rg.value;
        }
        // Receivers should always be able to verify what the gateway sends them.
        if (next.notifications.webhook.enabled && next.notifications.webhook.url && !next.notifications.webhook.secret) {
            next.notifications.webhook.secret = (0, crypto_1.randomHex)(24);
        }
        if (next.rollback.url && !next.rollback.secret)
            next.rollback.secret = (0, crypto_1.randomHex)(24);
        const warnings = [];
        const { slack: sl, telegram: tgs, webhook: wh } = next.notifications;
        // Only the link-based channels need a Public URL; Telegram polling and Slack Socket Mode do not.
        const linkChannels = [
            sl.enabled && sl.mode === "webhook" && sl.webhookUrl ? "Slack (webhook mode)" : null,
            tgs.enabled && tgs.mode === "links" && tgs.botToken && tgs.chatId ? "Telegram (links mode)" : null,
            wh.enabled && wh.url ? "the custom webhook" : null,
        ].filter(Boolean);
        if (linkChannels.length > 0 && !next.publicBaseUrl) {
            warnings.push(`${linkChannels.join(", ")} will not include one-tap Approve / Reject links because no Public URL is set. ` +
                "Telegram polling mode and Slack Socket Mode work without one.");
        }
        if (tgs.enabled && tgs.mode === "polling" && (!tgs.botToken || !tgs.chatId))
            warnings.push("Telegram polling needs both a bot token and a chat id.");
        if (sl.enabled && sl.mode === "socket" && (!sl.botToken || !sl.appToken || !sl.channelId)) {
            warnings.push("Slack Socket Mode needs a bot token (xoxb-), an app-level token (xapp-) and a channel id.");
        }
        if ((tgs.enabled && !tgs.approverIds) || (sl.enabled && sl.mode === "socket" && !sl.approverIds)) {
            warnings.push("No approver ids are set, so anyone in the chat / channel can approve. Add your user id to restrict it.");
        }
        const features = ctx.license.current().features;
        // Basic phone approvals are on every tier; Community runs ONE zero-tunnel connection
        // (Telegram polling bot/chat OR Slack Socket Mode). Enforced when the request changes notifications;
        // an older over-limit config (e.g. from an ended trial) only warns, so unrelated saves still work.
        const zeroTunnel = (0, notify_1.zeroTunnelChannelCount)(next.notifications);
        if (zeroTunnel > features.maxPhoneApprovalChannels) {
            const limitMessage = `Your plan includes ${features.maxPhoneApprovalChannels} zero-tunnel approval channel: Telegram polling OR Slack Socket Mode. ` +
                "Turn one off, or activate Mont Pro (or the 7-day instant trial) to run both.";
            if (n !== undefined) {
                (0, scope_1.sendLicenseRequired)(res, "maxPhoneApprovalChannels", limitMessage);
                return;
            }
            warnings.push(`${limitMessage} Until then only Telegram gets Approve / Reject buttons.`);
        }
        if (next.rollback.url && !features.rollbackWebhooks) {
            warnings.push("Compensating rollback webhooks are a Mont Pro feature: the URL is saved but will not be called until a license is active.");
        }
        if (next.responseGuard.enabled && next.responseGuard.onLargeArray === "block") {
            warnings.push(`Responses with any JSON array longer than ${next.responseGuard.maxArrayItems} items will now be withheld (502). Raise the limit if a legitimate endpoint returns long lists.`);
        }
        if (next.publicBaseUrl.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1)(:|$)/.test(next.publicBaseUrl)) {
            warnings.push("The Public URL uses plain http://. Approval links should travel over https://.");
        }
        if (input.listenPort !== undefined && next.listenPort !== null && next.listenPort !== port) {
            warnings.push(`The proxy keeps listening on port ${port} until it is restarted; it will use port ${next.listenPort} next time.`);
        }
        try {
            if (nextCfg.targetUrl !== cfg.targetUrl || nextCfg.rateLimitPerMinute !== cfg.rateLimitPerMinute)
                configStore.save(nextCfg);
            await settings.save(next);
            res.json({ success: true, ...snapshot(true), warnings });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Failed to save setup", err, "Could not save the gateway setup.");
        }
    });
    router.post("/setup/test-notification", async (req, res) => {
        if (req.user?.role !== "admin") {
            (0, utils_1.sendError)(res, 403, "Forbidden", "Only administrators can send test notifications.");
            return;
        }
        try {
            const results = await notifier.sendTest();
            if (results.length === 0) {
                (0, utils_1.sendError)(res, 400, "Bad Request", "No notification channel is enabled and fully configured.");
                return;
            }
            res.json({ success: results.every((r) => r.ok), results });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Test notification error", err, "Could not send the test notification.");
        }
    });
}
