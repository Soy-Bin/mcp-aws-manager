"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const INTEGRATION_SCHEMA_VERSION = 1;
const DEFAULT_DISPATCH_TIMEOUT_MS = 5000;

const CONNECTOR_CATALOG = Object.freeze({
  servicenow: Object.freeze({
    id: "servicenow",
    channel: "itsm",
    description: "ServiceNow incident table create",
    required: Object.freeze(["baseUrl", "apiToken"]),
    optional: Object.freeze(["table", "assignmentGroup", "category", "impact", "urgency"])
  }),
  jira: Object.freeze({
    id: "jira",
    channel: "itsm",
    description: "Jira issue create",
    required: Object.freeze(["baseUrl", "email", "apiToken", "projectKey", "issueType"]),
    optional: Object.freeze(["priority", "labels"])
  }),
  zendesk: Object.freeze({
    id: "zendesk",
    channel: "itsm",
    description: "Zendesk ticket create",
    required: Object.freeze(["baseUrl", "email", "apiToken"]),
    optional: Object.freeze(["groupId", "priority", "type"])
  }),
  pagerduty: Object.freeze({
    id: "pagerduty",
    channel: "oncall",
    description: "PagerDuty Events API trigger",
    required: Object.freeze(["routingKey"]),
    optional: Object.freeze(["source", "component", "group", "class"])
  }),
  opsgenie: Object.freeze({
    id: "opsgenie",
    channel: "oncall",
    description: "Opsgenie alert create",
    required: Object.freeze(["apiKey"]),
    optional: Object.freeze(["apiUrl", "priority", "responders"])
  }),
  slack: Object.freeze({
    id: "slack",
    channel: "chat",
    description: "Slack incoming webhook",
    required: Object.freeze(["webhookUrl"]),
    optional: Object.freeze(["channel", "username"])
  }),
  teams: Object.freeze({
    id: "teams",
    channel: "chat",
    description: "Microsoft Teams incoming webhook",
    required: Object.freeze(["webhookUrl"]),
    optional: Object.freeze([])
  }),
  webhook: Object.freeze({
    id: "webhook",
    channel: "generic",
    description: "Generic HTTP webhook",
    required: Object.freeze(["url"]),
    optional: Object.freeze(["method", "headers"])
  })
});

const POLICY_PACKS = Object.freeze({
  balanced: Object.freeze({
    id: "balanced",
    description: "Default policy: mutable operations allowed with explicit confirmation."
  }),
  strict_change: Object.freeze({
    id: "strict_change",
    description: "Strict policy: blocks mutable operations unless policyOverride is explicitly set."
  }),
  readonly_only: Object.freeze({
    id: "readonly_only",
    description: "Readonly policy: blocks all mutable operations."
  })
});

function normalizeId(value) {
  return String(value == null ? "" : value).trim().toLowerCase().replace(/[^a-z0-9_]/g, "");
}

function normalizePolicyPackId(value) {
  const id = normalizeId(value || "balanced");
  if (POLICY_PACKS[id]) return id;
  return "balanced";
}

function defaultIntegrationConfigPath() {
  return path.join(os.homedir(), ".mcp-aws-manager", "integrations.json");
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

function createDefaultIntegrationState() {
  const integrations = {};
  for (const id of Object.keys(CONNECTOR_CATALOG)) {
    integrations[id] = { enabled: false, config: {}, updatedAt: null };
  }
  return {
    schemaVersion: INTEGRATION_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    policy: {
      activePack: "balanced"
    },
    integrations
  };
}

function normalizeIntegrationState(raw) {
  const base = createDefaultIntegrationState();
  if (!raw || typeof raw !== "object") return base;

  const out = {
    ...base,
    schemaVersion: INTEGRATION_SCHEMA_VERSION,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : base.updatedAt,
    policy: {
      activePack: normalizePolicyPackId(raw.policy && raw.policy.activePack)
    },
    integrations: { ...base.integrations }
  };

  if (raw.integrations && typeof raw.integrations === "object") {
    for (const [name, entry] of Object.entries(raw.integrations)) {
      const id = normalizeId(name);
      if (!CONNECTOR_CATALOG[id]) continue;
      const source = entry && typeof entry === "object" ? entry : {};
      out.integrations[id] = {
        enabled: Boolean(source.enabled),
        config: source.config && typeof source.config === "object" ? cloneJson(source.config) : {},
        updatedAt: typeof source.updatedAt === "string" ? source.updatedAt : null
      };
    }
  }

  return out;
}

function loadIntegrationState(configPath) {
  const resolved = path.resolve(configPath || defaultIntegrationConfigPath());
  if (!fs.existsSync(resolved)) {
    return { path: resolved, state: createDefaultIntegrationState(), existed: false };
  }
  const text = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(text);
  return { path: resolved, state: normalizeIntegrationState(parsed), existed: true };
}

function saveIntegrationState(configPath, state) {
  const resolved = path.resolve(configPath || defaultIntegrationConfigPath());
  const normalized = normalizeIntegrationState(state);
  normalized.updatedAt = new Date().toISOString();
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, JSON.stringify(normalized, null, 2) + "\n", "utf8");
  return resolved;
}

function listConnectorCatalog() {
  return Object.values(CONNECTOR_CATALOG).map((item) => ({
    ...item,
    required: Array.from(item.required),
    optional: Array.from(item.optional)
  }));
}

function connectorExists(name) {
  return Boolean(CONNECTOR_CATALOG[normalizeId(name)]);
}

function getConnectorSpec(name) {
  const id = normalizeId(name);
  return CONNECTOR_CATALOG[id] || null;
}

function redactSensitive(value) {
  if (value == null) return value;
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item));
  const out = {};
  for (const [key, val] of Object.entries(value)) {
    const normalized = String(key || "").toLowerCase();
    if (
      normalized.includes("token")
      || normalized.includes("secret")
      || normalized.includes("password")
      || normalized.includes("apikey")
      || normalized.includes("api_key")
    ) {
      out[key] = val == null || val === "" ? val : "***";
    } else {
      out[key] = redactSensitive(val);
    }
  }
  return out;
}

function parseSetPairs(setPairs) {
  const updates = {};
  for (const pair of Array.isArray(setPairs) ? setPairs : []) {
    const text = String(pair || "");
    const eq = text.indexOf("=");
    if (eq <= 0) {
      throw new Error(`Invalid --set '${text}'. Use key=value format.`);
    }
    const key = text.slice(0, eq).trim();
    const value = text.slice(eq + 1).trim();
    if (!key) {
      throw new Error(`Invalid --set '${text}'. Key cannot be empty.`);
    }
    updates[key] = value;
  }
  return updates;
}

function validateConnectorConfig(name, config) {
  const spec = getConnectorSpec(name);
  if (!spec) {
    return { ok: false, missing: ["unknown_connector"] };
  }
  const source = config && typeof config === "object" ? config : {};
  const missing = [];
  for (const key of spec.required) {
    const value = source[key];
    if (value == null || String(value).trim() === "") missing.push(key);
  }
  return { ok: missing.length === 0, missing };
}

function getEnabledConnectors(state) {
  const normalized = normalizeIntegrationState(state);
  const out = [];
  for (const [id, entry] of Object.entries(normalized.integrations)) {
    if (!entry || entry.enabled !== true) continue;
    out.push({
      id,
      channel: CONNECTOR_CATALOG[id].channel,
      config: entry.config || {}
    });
  }
  return out;
}

function setIntegrationEnabled(state, name, enabled) {
  const id = normalizeId(name);
  if (!CONNECTOR_CATALOG[id]) {
    throw new Error(`Unknown integration '${name}'.`);
  }
  const normalized = normalizeIntegrationState(state);
  const current = normalized.integrations[id] || { enabled: false, config: {}, updatedAt: null };
  normalized.integrations[id] = {
    enabled: Boolean(enabled),
    config: current.config && typeof current.config === "object" ? current.config : {},
    updatedAt: new Date().toISOString()
  };
  return normalized;
}

function updateIntegrationConfig(state, name, updates) {
  const id = normalizeId(name);
  if (!CONNECTOR_CATALOG[id]) {
    throw new Error(`Unknown integration '${name}'.`);
  }
  const normalized = normalizeIntegrationState(state);
  const current = normalized.integrations[id] || { enabled: false, config: {}, updatedAt: null };
  normalized.integrations[id] = {
    enabled: current.enabled === true,
    config: {
      ...(current.config && typeof current.config === "object" ? current.config : {}),
      ...(updates && typeof updates === "object" ? updates : {})
    },
    updatedAt: new Date().toISOString()
  };
  return normalized;
}

function setPolicyPack(state, policyPack) {
  const normalized = normalizeIntegrationState(state);
  normalized.policy.activePack = normalizePolicyPackId(policyPack);
  normalized.updatedAt = new Date().toISOString();
  return normalized;
}

function evaluatePolicyPack(policyPack, context = {}) {
  const id = normalizePolicyPackId(policyPack);
  const surface = String(context.surface || "readonly").toLowerCase();
  const override = Boolean(context.policyOverride);
  if (surface !== "mutate") {
    return { allowed: true, packId: id, reason: "surface-readonly" };
  }

  if (id === "readonly_only") {
    return {
      allowed: false,
      packId: id,
      code: "POLICY_PACK_BLOCKED_CHANGE",
      message: "Policy pack readonly_only blocks all mutable operations.",
      hint: "Switch policy pack to balanced/strict_change or run readonly-only workflow."
    };
  }
  if (id === "strict_change" && !override) {
    return {
      allowed: false,
      packId: id,
      code: "POLICY_PACK_BLOCKED_CHANGE",
      message: "Policy pack strict_change requires explicit policy override for mutable operations.",
      hint: "Set --policy-override to acknowledge strict policy exception."
    };
  }
  return { allowed: true, packId: id, reason: override ? "override" : "policy-allow" };
}

function toLowerSet(raw) {
  if (!raw) return null;
  if (Array.isArray(raw)) {
    return new Set(raw.map((v) => String(v).trim().toLowerCase()).filter(Boolean));
  }
  if (typeof raw === "string") {
    return new Set(raw.split(",").map((v) => v.trim().toLowerCase()).filter(Boolean));
  }
  return null;
}

function connectorWantsEvent(config, eventType, channel) {
  const explicit = toLowerSet(config && config.events);
  if (explicit && explicit.size) {
    return explicit.has(eventType);
  }
  if (channel === "oncall") return eventType === "incident";
  if (channel === "itsm") return eventType === "incident" || eventType === "action_required";
  if (channel === "chat") return eventType === "incident";
  return eventType === "incident" || eventType === "action_required";
}

function asUrl(value) {
  const text = String(value == null ? "" : value).trim();
  if (!text) return null;
  if (!/^https?:\/\//i.test(text)) return null;
  return text;
}

function normalizeBaseUrl(value) {
  const url = asUrl(value);
  if (!url) return null;
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

function truncate(value, max = 320) {
  const text = String(value == null ? "" : value);
  if (text.length <= max) return text;
  return text.slice(0, max) + "...";
}

function buildIncidentText(event) {
  const severity = String(event && event.severity ? event.severity : "unknown");
  const runId = String(event && event.runId ? event.runId : "-");
  const triggerCount = Number(event && event.triggerCount ? event.triggerCount : 0);
  const title = `[AWS MCP] Incident ${severity.toUpperCase()} (run=${runId})`;
  const lines = [
    title,
    `severity=${severity}`,
    `triggerCount=${triggerCount}`
  ];
  const triggers = Array.isArray(event && event.triggers) ? event.triggers : [];
  for (const trigger of triggers.slice(0, 10)) {
    lines.push(`- ${String(trigger)}`);
  }
  return { title, text: lines.join("\n") };
}

function buildActionRequiredText(event) {
  const runId = String(event && event.runId ? event.runId : "-");
  const actions = Array.isArray(event && event.requiredActions) ? event.requiredActions : [];
  const title = `[AWS MCP] ACTION_REQUIRED (${actions.length}) (run=${runId})`;
  const lines = [title];
  for (const item of actions.slice(0, 20)) {
    const code = String(item && item.code ? item.code : "UNKNOWN");
    const message = String(item && item.message ? item.message : "");
    lines.push(`- [${code}] ${message}`);
  }
  return { title, text: lines.join("\n") };
}

function buildConnectorRequest(connectorId, config, eventType, eventPayload) {
  const base = config && typeof config === "object" ? config : {};
  const incident = buildIncidentText(eventPayload);
  const actionRequired = buildActionRequiredText(eventPayload);
  const summary = eventType === "incident" ? incident : actionRequired;

  if (connectorId === "webhook") {
    const url = asUrl(base.url);
    if (!url) return { error: "webhook.url is required and must start with http(s)://" };
    const method = String(base.method || "POST").trim().toUpperCase();
    const headers = {
      "content-type": "application/json",
      ...(base.headers && typeof base.headers === "object" ? base.headers : {})
    };
    return { url, method, headers, body: eventPayload };
  }

  if (connectorId === "slack") {
    const webhookUrl = asUrl(base.webhookUrl);
    if (!webhookUrl) return { error: "slack.webhookUrl is required." };
    return {
      url: webhookUrl,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: {
        text: summary.text,
        username: base.username || undefined,
        channel: base.channel || undefined
      }
    };
  }

  if (connectorId === "teams") {
    const webhookUrl = asUrl(base.webhookUrl);
    if (!webhookUrl) return { error: "teams.webhookUrl is required." };
    return {
      url: webhookUrl,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: {
        text: summary.text
      }
    };
  }

  if (connectorId === "pagerduty") {
    const routingKey = String(base.routingKey || "").trim();
    if (!routingKey) return { error: "pagerduty.routingKey is required." };
    const severity = String(eventPayload && eventPayload.severity ? eventPayload.severity : "error").toLowerCase();
    const mappedSeverity = ["critical", "error", "warning", "info"].includes(severity) ? severity : "error";
    return {
      url: "https://events.pagerduty.com/v2/enqueue",
      method: "POST",
      headers: { "content-type": "application/json" },
      body: {
        routing_key: routingKey,
        event_action: "trigger",
        dedup_key: String(eventPayload && eventPayload.runId ? eventPayload.runId : Date.now()),
        payload: {
          summary: summary.title,
          source: String(base.source || "mcp-aws-manager"),
          severity: mappedSeverity,
          component: base.component || "aws-operations",
          group: base.group || undefined,
          class: base.class || undefined,
          custom_details: eventPayload
        }
      }
    };
  }

  if (connectorId === "opsgenie") {
    const apiKey = String(base.apiKey || "").trim();
    if (!apiKey) return { error: "opsgenie.apiKey is required." };
    const apiUrl = normalizeBaseUrl(base.apiUrl || "https://api.opsgenie.com");
    return {
      url: `${apiUrl}/v2/alerts`,
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `GenieKey ${apiKey}`
      },
      body: {
        message: summary.title,
        description: summary.text,
        priority: String(base.priority || "P2"),
        details: eventPayload,
        responders: Array.isArray(base.responders) ? base.responders : undefined
      }
    };
  }

  if (connectorId === "servicenow") {
    const baseUrl = normalizeBaseUrl(base.baseUrl);
    const apiToken = String(base.apiToken || "").trim();
    if (!baseUrl) return { error: "servicenow.baseUrl is required." };
    if (!apiToken) return { error: "servicenow.apiToken is required." };
    const table = String(base.table || "incident").trim();
    return {
      url: `${baseUrl}/api/now/table/${encodeURIComponent(table)}`,
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Bearer ${apiToken}`
      },
      body: {
        short_description: summary.title,
        description: summary.text,
        category: String(base.category || "infrastructure"),
        impact: String(base.impact || "2"),
        urgency: String(base.urgency || "2"),
        assignment_group: base.assignmentGroup || undefined
      }
    };
  }

  if (connectorId === "jira") {
    const baseUrl = normalizeBaseUrl(base.baseUrl);
    const email = String(base.email || "").trim();
    const apiToken = String(base.apiToken || "").trim();
    const projectKey = String(base.projectKey || "").trim();
    const issueType = String(base.issueType || "").trim();
    if (!baseUrl || !email || !apiToken || !projectKey || !issueType) {
      return { error: "jira.baseUrl,email,apiToken,projectKey,issueType are required." };
    }
    const auth = Buffer.from(`${email}:${apiToken}`, "utf8").toString("base64");
    return {
      url: `${baseUrl}/rest/api/3/issue`,
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Basic ${auth}`
      },
      body: {
        fields: {
          project: { key: projectKey },
          summary: summary.title,
          issuetype: { name: issueType },
          description: {
            type: "doc",
            version: 1,
            content: [{
              type: "paragraph",
              content: [{ type: "text", text: truncate(summary.text, 3000) }]
            }]
          },
          priority: base.priority ? { name: String(base.priority) } : undefined,
          labels: Array.isArray(base.labels) ? base.labels : undefined
        }
      }
    };
  }

  if (connectorId === "zendesk") {
    const baseUrl = normalizeBaseUrl(base.baseUrl);
    const email = String(base.email || "").trim();
    const apiToken = String(base.apiToken || "").trim();
    if (!baseUrl || !email || !apiToken) {
      return { error: "zendesk.baseUrl,email,apiToken are required." };
    }
    const auth = Buffer.from(`${email}/token:${apiToken}`, "utf8").toString("base64");
    return {
      url: `${baseUrl}/api/v2/tickets.json`,
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Basic ${auth}`
      },
      body: {
        ticket: {
          subject: summary.title,
          comment: { body: summary.text },
          priority: base.priority || "normal",
          type: base.type || "incident",
          group_id: base.groupId ? Number(base.groupId) : undefined
        }
      }
    };
  }

  return { error: `Unsupported connector '${connectorId}'.` };
}

async function dispatchIntegrationEvents(state, eventType, eventPayload, options = {}) {
  const timeoutMs = Math.max(1000, Math.round(Number(options.timeoutMs || DEFAULT_DISPATCH_TIMEOUT_MS)));
  const enabled = getEnabledConnectors(state);
  const results = [];
  const requiredActions = [];
  const warnings = [];

  for (const connector of enabled) {
    if (!connectorWantsEvent(connector.config, eventType, connector.channel)) {
      continue;
    }
    const request = buildConnectorRequest(connector.id, connector.config, eventType, eventPayload);
    if (request.error) {
      results.push({
        id: connector.id,
        channel: connector.channel,
        ok: false,
        status: "invalid-config",
        detail: request.error
      });
      requiredActions.push({
        code: "INTEGRATION_CONFIG_MISSING",
        message: `Integration '${connector.id}' configuration is incomplete.`,
        hint: request.error
      });
      continue;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(request.url, {
        method: request.method || "POST",
        headers: request.headers || { "content-type": "application/json" },
        body: request.body == null ? undefined : JSON.stringify(request.body),
        signal: controller.signal
      });
      clearTimeout(timer);
      const body = await response.text();
      const ok = response.ok;
      results.push({
        id: connector.id,
        channel: connector.channel,
        ok,
        status: response.status,
        detail: truncate(body, 240)
      });
      if (!ok) {
        warnings.push(`Integration '${connector.id}' dispatch failed with HTTP ${response.status}.`);
        requiredActions.push({
          code: "INTEGRATION_DISPATCH_FAILED",
          message: `Integration '${connector.id}' returned HTTP ${response.status}.`,
          hint: truncate(body, 200)
        });
      }
    } catch (error) {
      clearTimeout(timer);
      const detail = error && error.message ? error.message : String(error);
      results.push({
        id: connector.id,
        channel: connector.channel,
        ok: false,
        status: "error",
        detail
      });
      warnings.push(`Integration '${connector.id}' dispatch error: ${detail}`);
      requiredActions.push({
        code: "INTEGRATION_DISPATCH_FAILED",
        message: `Integration '${connector.id}' dispatch failed.`,
        hint: detail
      });
    }
  }

  const successCount = results.filter((item) => item.ok).length;
  const failureCount = results.length - successCount;
  return { results, successCount, failureCount, warnings, requiredActions };
}

async function doctorIntegrations(state, options = {}) {
  const normalized = normalizeIntegrationState(state);
  const checkLive = options.checkLive === true;
  const timeoutMs = Math.max(1000, Math.round(Number(options.timeoutMs || DEFAULT_DISPATCH_TIMEOUT_MS)));
  const rows = [];

  for (const spec of listConnectorCatalog()) {
    const entry = normalized.integrations[spec.id] || { enabled: false, config: {} };
    const validation = validateConnectorConfig(spec.id, entry.config);
    const row = {
      id: spec.id,
      channel: spec.channel,
      enabled: entry.enabled === true,
      configured: validation.ok,
      missing: validation.missing,
      live: "skipped",
      liveDetail: ""
    };

    if (row.enabled && checkLive && validation.ok) {
      const req = buildConnectorRequest(spec.id, entry.config, "incident", {
        runId: "doctor",
        severity: "info",
        triggerCount: 0,
        triggers: []
      });
      if (req.error) {
        row.live = "fail";
        row.liveDetail = req.error;
      } else {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const response = await fetch(req.url, {
            method: "OPTIONS",
            headers: req.headers || {},
            signal: controller.signal
          });
          clearTimeout(timer);
          row.live = "ok";
          row.liveDetail = `HTTP ${response.status}`;
        } catch (error) {
          clearTimeout(timer);
          row.live = "fail";
          row.liveDetail = error && error.message ? error.message : String(error);
        }
      }
    }

    rows.push(row);
  }
  return rows;
}

module.exports = {
  INTEGRATION_SCHEMA_VERSION,
  CONNECTOR_CATALOG,
  POLICY_PACKS,
  DEFAULT_DISPATCH_TIMEOUT_MS,
  defaultIntegrationConfigPath,
  createDefaultIntegrationState,
  normalizeIntegrationState,
  loadIntegrationState,
  saveIntegrationState,
  listConnectorCatalog,
  connectorExists,
  getConnectorSpec,
  parseSetPairs,
  validateConnectorConfig,
  setIntegrationEnabled,
  updateIntegrationConfig,
  setPolicyPack,
  evaluatePolicyPack,
  redactSensitive,
  dispatchIntegrationEvents,
  doctorIntegrations
};

