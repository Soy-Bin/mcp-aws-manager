"use strict";

const OUTPUT_SCHEMA = "mcp.aws.output.v1";
const OUTPUT_SCHEMA_VERSION = "2026-03-05";
const OUTPUT_FORMATS = Object.freeze(["json", "csv", "markdown", "html"]);

const OUTPUT_SECTIONS = Object.freeze([
  "overview",
  "inventory",
  "runtime",
  "application",
  "iac",
  "cicd",
  "backupDr",
  "security",
  "finops",
  "incident",
  "actions",
  "governance"
]);

const OUTPUT_FIELD_NAMES = Object.freeze([
  "resourceType", "service", "resourceId",
  "profile", "accountId", "region", "instanceId", "name", "state", "privateIp", "publicIp", "publicDns",
  "platform", "iamInstanceProfileArn", "ssmManaged", "ssmOnline", "ssmPingStatus", "ssmLastPingDateTime",
  "ssmAgentVersion", "ssmPlatformName", "ssmPlatformVersion", "remediationStatus",
  "manualInput", "connectionMode", "sshHost", "sshUser", "sshPort", "sshPemPath", "sshPemKeyName",
  "lambdaFunctionName", "lambdaFunctionArn", "lambdaRuntime", "lambdaHandler", "lambdaRole", "lambdaLastModified",
  "lambdaState", "lambdaPackageType", "lambdaTimeoutSec", "lambdaMemoryMb", "lambdaVpcConfigured",
  "albArn", "albType", "albScheme", "albDnsName", "albVpcId", "albListenerPorts",
  "targetGroupArn", "targetGroupType", "targetGroupPort", "targetGroupProtocol", "targetGroupVpcId", "targetGroupLoadBalancers",
  "asgName", "asgDesiredCapacity", "asgMinSize", "asgMaxSize", "asgInstanceCount", "asgLaunchTemplate",
  "rdsIdentifier", "rdsEngine", "rdsEngineVersion", "rdsStatus", "rdsMultiAz", "rdsEndpoint", "rdsStorageGb",
  "elasticacheClusterId", "elasticacheEngine", "elasticacheEngineVersion", "elasticacheNodeType", "elasticacheStatus", "elasticacheNumNodes",
  "route53ZoneId", "route53ZoneName", "route53PrivateZone", "route53RecordSetCount", "route53CallerReference",
  "vpcId", "vpcCidr", "vpcState", "vpcIsDefault",
  "subnetId", "subnetCidr", "subnetVpcId", "subnetAz", "subnetAvailableIps",
  "securityGroupId", "securityGroupVpcId", "securityGroupIngressCount", "securityGroupEgressCount",
  "ecsClusterArn", "ecsClusterName", "ecsClusterStatus", "ecsClusterRunningTasks", "ecsClusterPendingTasks", "ecsClusterActiveServices",
  "ecsServiceArn", "ecsServiceName", "ecsServiceClusterArn", "ecsServiceDesiredCount", "ecsServiceRunningCount", "ecsServicePendingCount", "ecsServiceLaunchType",
  "s3BucketName", "s3BucketRegion", "s3CreationDate",
  "iamRoleName", "iamRoleArn", "iamRolePath", "iamRoleCreatedAt", "iamRoleLastUsedAt",
  "kmsKeyId", "kmsKeyArn", "kmsKeyState", "kmsKeyManager", "kmsKeySpec",
  "cloudwatchAlarmName", "cloudwatchAlarmArn", "cloudwatchAlarmState", "cloudwatchAlarmNamespace", "cloudwatchAlarmMetricName",
  "cloudtrailTrailName", "cloudtrailTrailArn", "cloudtrailHomeRegion", "cloudtrailMultiRegion",
  "configRecorderName", "configRecorderStatus", "configDeliveryChannelName", "configAllSupported",
  "secretName", "secretArn", "secretRotationEnabled", "secretLastRotatedDate", "secretLastChangedDate",
  "parameterName", "parameterType", "parameterTier", "parameterVersion", "parameterLastModifiedDate",
  "ecrRepositoryName", "ecrRepositoryArn", "ecrImageTagMutability", "ecrScanOnPush", "ecrImageCount",
  "dynamodbTableName", "dynamodbTableArn", "dynamodbTableStatus", "dynamodbBillingMode", "dynamodbItemCount", "dynamodbTableSizeBytes",
  "snsTopicArn", "snsTopicName",
  "eventbridgeBusName", "eventbridgeBusArn",
  "sqsQueueName", "sqsQueueUrl", "sqsQueueArn", "sqsVisibilityTimeoutSec",
  "acmCertificateArn", "acmDomainName", "acmCertificateStatus", "acmCertificateType", "acmNotBefore", "acmNotAfter", "acmIssuedAt", "acmKeyAlgorithm", "acmInUseByCount",
  "kinesisStreamName", "kinesisStreamArn", "kinesisStreamStatus", "kinesisOpenShardCount", "kinesisRetentionHours", "kinesisEncryptionType", "kinesisStreamMode",
  "mskClusterArn", "mskClusterName", "mskClusterState", "mskKafkaVersion", "mskBrokerNodeCount", "mskStorageMode",
  "budgetName", "budgetType", "budgetLimitAmount", "budgetLimitUnit", "budgetTimeUnit",
  "costAnomalyId", "costAnomalySeverity", "costAnomalyImpact", "costAnomalyStatus", "costAnomalyService",
  "ebsVolumeId", "ebsVolumeType", "ebsVolumeState", "ebsAvailabilityZone", "ebsSizeGb", "ebsIops", "ebsThroughputMbps", "ebsEncrypted", "ebsSnapshotId", "ebsAttachmentCount",
  "efsFileSystemId", "efsFileSystemArn", "efsLifeCycleState", "efsPerformanceMode", "efsThroughputMode", "efsEncrypted", "efsSizeBytes", "efsProvisionedThroughputInMibps",
  "eksClusterName", "eksClusterArn", "eksVersion", "eksStatus", "eksEndpoint", "eksPlatformVersion", "eksRoleArn",
  "apiGatewayRestApiId", "apiGatewayRestApiName", "apiGatewayRestApiEndpointType", "apiGatewayRestApiProtocol", "apiGatewayRestApiCreatedDate", "apiGatewayRestApiVersion",
  "apiGatewayV2ApiId", "apiGatewayV2ApiName", "apiGatewayV2ProtocolType", "apiGatewayV2ApiEndpoint", "apiGatewayV2RouteSelectionExpression", "apiGatewayV2CreatedDate",
  "cloudfrontDistributionId", "cloudfrontDistributionArn", "cloudfrontDomainName", "cloudfrontStatus", "cloudfrontEnabled", "cloudfrontPriceClass", "cloudfrontHttpVersion",
  "wafWebAclId", "wafWebAclArn", "wafWebAclName", "wafWebAclDescription", "wafWebAclScope", "wafWebAclCapacity",
  "shieldProtectionId", "shieldProtectionArn", "shieldProtectionName", "shieldProtectedResourceArn",
  "sfnStateMachineArn", "sfnStateMachineName", "sfnType", "sfnCreationDate",
  "cloudwatchLogGroupName", "cloudwatchLogGroupArn", "cloudwatchLogGroupStoredBytes", "cloudwatchLogGroupRetentionDays", "cloudwatchLogGroupMetricFilterCount",
  "xrayGroupName", "xrayGroupArn", "xrayFilterExpression", "xrayInsightsEnabled",
  "inspector2FindingArn", "inspector2FindingTitle", "inspector2Severity", "inspector2Status", "inspector2ResourceType",
  "redshiftClusterIdentifier", "redshiftClusterNamespaceArn", "redshiftNodeType", "redshiftClusterStatus", "redshiftClusterVersion", "redshiftNumberOfNodes", "redshiftEncrypted", "redshiftEndpoint",
  "opensearchDomainName", "opensearchDomainArn", "opensearchEngineVersion", "opensearchEndpoint", "opensearchInstanceType", "opensearchInstanceCount", "opensearchVpcId", "opensearchDomainProcessing",
  "organizationsAccountId", "organizationsAccountName", "organizationsAccountEmail", "organizationsAccountStatus", "organizationsAccountJoinedMethod", "organizationsAccountJoinedTimestamp",
  "controlTowerLandingZoneArn", "controlTowerLandingZoneName", "controlTowerLandingZoneStatus", "controlTowerLatestAvailableVersion", "controlTowerLandingZoneVersion",
  "runtimeSnapshotStatus", "runtimeSnapshotCollectedAt", "runtimeSnapshotOutput", "runtimeSnapshotError"
]);

const PROFILE_ALIAS = Object.freeze({
  compact: "exec",
  auditable: "audit"
});

const PROFILE_PRESETS = Object.freeze({
  operator: Object.freeze({
    sections: Object.freeze(["overview", "inventory", "runtime", "application", "actions"]),
    fields: Object.freeze([
      "resourceType", "service", "resourceId", "name",
      "profile", "region", "state", "privateIp", "publicIp",
      "ssmManaged", "ssmOnline", "runtimeSnapshotStatus"
    ])
  }),
  audit: Object.freeze({
    sections: Object.freeze(OUTPUT_SECTIONS),
    fields: Object.freeze(OUTPUT_FIELD_NAMES)
  }),
  exec: Object.freeze({
    sections: Object.freeze(["overview", "incident", "actions"]),
    fields: Object.freeze(["resourceType", "service", "resourceId", "name", "profile", "region", "state"])
  }),
  finops: Object.freeze({
    sections: Object.freeze(["overview", "finops", "inventory", "actions"]),
    fields: Object.freeze(["resourceType", "service", "resourceId", "name", "profile", "region", "state", "rdsEngine", "lambdaRuntime", "asgDesiredCapacity"])
  }),
  incident: Object.freeze({
    sections: Object.freeze(["overview", "runtime", "application", "security", "incident", "actions"]),
    fields: Object.freeze(["resourceType", "service", "resourceId", "name", "profile", "region", "state", "publicIp", "ssmOnline", "runtimeSnapshotStatus"])
  })
});

const OUTPUT_PROFILE_NAMES = Object.freeze([
  "operator",
  "audit",
  "exec",
  "finops",
  "incident",
  "compact",
  "auditable"
]);

const CLIENT_DEFAULT_PROFILE = Object.freeze({
  codex: "compact",
  claude: "auditable",
  cursor: "operator",
  operator: "operator",
  default: "operator"
});

const OUTPUT_RENDERER_TEMPLATES = Object.freeze(["default", "compact"]);

function parseCsv(raw) {
  if (!raw) return [];
  return String(raw)
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

function normalizeText(value) {
  return String(value == null ? "" : value).trim().toLowerCase();
}

function normalizeOutputProfile(value) {
  const raw = normalizeText(value);
  if (!raw) return null;
  const canonical = PROFILE_ALIAS[raw] || raw;
  if (!PROFILE_PRESETS[canonical]) return null;
  return canonical;
}

function normalizeClientProfile(value) {
  const raw = normalizeText(value);
  if (!raw) return null;
  if (CLIENT_DEFAULT_PROFILE[raw]) return raw;
  return null;
}

function normalizeRendererTemplate(value) {
  const raw = normalizeText(value);
  if (!raw) return "default";
  if (OUTPUT_RENDERER_TEMPLATES.includes(raw)) return raw;
  return "default";
}

function detectClientProfileFromEnv() {
  const explicit = normalizeClientProfile(process.env.MCP_AWS_CLIENT_PROFILE);
  if (explicit) return explicit;
  if (process.env.CODEX_HOME || process.env.CODEX || process.env.MCP_CLIENT_CODEX) return "codex";
  if (process.env.CLAUDE_CODE || process.env.MCP_CLIENT_CLAUDE) return "claude";
  if (process.env.CURSOR_SESSION || process.env.CURSOR_TRACE_ID || process.env.MCP_CLIENT_CURSOR) return "cursor";
  return null;
}

function resolveProfile(requestedProfile, clientProfile) {
  const explicit = normalizeOutputProfile(requestedProfile);
  if (explicit) {
    return { outputProfile: explicit, source: "requested", clientProfile: normalizeClientProfile(clientProfile) };
  }
  const client = normalizeClientProfile(clientProfile) || detectClientProfileFromEnv();
  if (client) {
    const mapped = normalizeOutputProfile(CLIENT_DEFAULT_PROFILE[client]);
    if (mapped) {
      return { outputProfile: mapped, source: "client-default", clientProfile: client };
    }
  }
  return { outputProfile: "operator", source: "default", clientProfile: client || null };
}

function sanitizeSections(requestedSections, presetSections) {
  const requested = (Array.isArray(requestedSections) ? requestedSections : parseCsv(requestedSections))
    .map((item) => String(item).trim())
    .filter(Boolean);
  if (!requested.length) {
    return { requested: [], effective: presetSections.slice() };
  }
  const allowed = new Set(OUTPUT_SECTIONS);
  const out = [];
  for (const item of requested) {
    if (!allowed.has(item)) continue;
    if (!out.includes(item)) out.push(item);
  }
  if (!out.length) {
    return { requested, effective: presetSections.slice() };
  }
  return { requested, effective: out };
}

function sanitizeFields(includeFields, excludeFields, presetFields) {
  const include = (Array.isArray(includeFields) ? includeFields : parseCsv(includeFields))
    .map((item) => String(item).trim())
    .filter(Boolean);
  const exclude = new Set(
    (Array.isArray(excludeFields) ? excludeFields : parseCsv(excludeFields))
      .map((item) => String(item).trim())
      .filter(Boolean)
  );

  const base = include.length ? include : presetFields.slice();
  const allowed = new Set(OUTPUT_FIELD_NAMES);
  const effective = [];
  for (const field of base) {
    if (!allowed.has(field)) continue;
    if (exclude.has(field)) continue;
    if (!effective.includes(field)) effective.push(field);
  }
  if (!effective.length) {
    effective.push("resourceType", "resourceId", "profile", "region", "state");
  }

  return {
    requestedIncludeFields: include,
    requestedExcludeFields: Array.from(exclude),
    effectiveFields: effective
  };
}

function getFieldValue(record, field) {
  if (field === "runtimeSnapshotStatus") return record && record.runtimeSnapshot ? record.runtimeSnapshot.status : null;
  if (field === "runtimeSnapshotCollectedAt") return record && record.runtimeSnapshot ? record.runtimeSnapshot.collectedAt : null;
  if (field === "runtimeSnapshotOutput") return record && record.runtimeSnapshot ? record.runtimeSnapshot.output : null;
  if (field === "runtimeSnapshotError") return record && record.runtimeSnapshot ? record.runtimeSnapshot.errorOutput : null;
  return record ? record[field] : null;
}

function projectRecord(record, fields) {
  const out = {};
  for (const field of fields) {
    out[field] = getFieldValue(record, field);
  }
  return out;
}

function summarizeRecords(records) {
  const byType = {};
  const byService = {};
  const profileSet = new Set();
  const regionSet = new Set();
  let ssmManagedCount = 0;
  let ssmOnlineCount = 0;
  let snapshotCount = 0;
  let snapshotSuccessCount = 0;

  for (const record of Array.isArray(records) ? records : []) {
    const type = record && record.resourceType ? String(record.resourceType) : "unknown";
    const service = record && record.service ? String(record.service) : "unknown";
    byType[type] = (byType[type] || 0) + 1;
    byService[service] = (byService[service] || 0) + 1;
    if (record && record.profile) profileSet.add(String(record.profile));
    if (record && record.region) regionSet.add(String(record.region));
    if (record && record.ssmManaged === true) ssmManagedCount += 1;
    if (record && record.ssmOnline === true) ssmOnlineCount += 1;
    if (record && record.runtimeSnapshot) {
      snapshotCount += 1;
      if (record.runtimeSnapshot.status === "Success") snapshotSuccessCount += 1;
    }
  }

  return {
    totalRecords: Array.isArray(records) ? records.length : 0,
    byType,
    byService,
    profiles: Array.from(profileSet).sort(),
    regions: Array.from(regionSet).sort(),
    ssmManagedCount,
    ssmOnlineCount,
    runtimeSnapshotCount: snapshotCount,
    runtimeSnapshotSuccessCount: snapshotSuccessCount
  };
}

function pickSectionPayload(section, context) {
  const summary = context.summary || {};
  const insights = context.domainInsights || {};
  const warnings = Array.isArray(context.warnings) ? context.warnings : [];
  const requiredActions = Array.isArray(context.requiredActions) ? context.requiredActions : [];
  const runtimeStats = context.runtimeStats || {};
  const runMeta = context.runMeta || {};

  if (section === "overview") return summary;
  if (section === "inventory") return { byType: summary.byType || {}, byService: summary.byService || {}, totalRecords: summary.totalRecords || 0 };
  if (section === "runtime") {
    return {
      ssmManagedCount: summary.ssmManagedCount || 0,
      ssmOnlineCount: summary.ssmOnlineCount || 0,
      runtimeSnapshotCount: summary.runtimeSnapshotCount || 0,
      runtimeSnapshotSuccessCount: summary.runtimeSnapshotSuccessCount || 0,
      remediationAttempts: runtimeStats.remediationAttempts || 0,
      remediationChanged: runtimeStats.remediationChanged || 0
    };
  }
  if (section === "application") return insights.application || {};
  if (section === "iac") return insights.iac || {};
  if (section === "cicd") return insights.cicd || {};
  if (section === "backupDr") return insights.backupDr || {};
  if (section === "security") return insights.security || {};
  if (section === "finops") return insights.finops || {};
  if (section === "incident") return insights.incident || {};
  if (section === "actions") {
    return {
      warningCount: warnings.length,
      requiredActionCount: requiredActions.length,
      warnings,
      requiredActions
    };
  }
  if (section === "governance") {
    return {
      runId: runMeta.runId || null,
      runStartedAt: runMeta.runStartedAt || null,
      runFinishedAt: runMeta.runFinishedAt || null,
      outputHash: runMeta.outputHash || null,
      recordsHash: runMeta.recordsHash || null,
      htmlHash: runMeta.htmlHash || null,
      generatedArtifacts: runMeta.generatedArtifacts || null
    };
  }
  return {};
}

function buildOutputBundle(params = {}) {
  const rawRecords = Array.isArray(params.rawRecords) ? params.rawRecords : [];
  const resolved = resolveProfile(params.outputProfile, params.clientProfile);
  const preset = PROFILE_PRESETS[resolved.outputProfile] || PROFILE_PRESETS.operator;
  const sectionPlan = sanitizeSections(params.sections, preset.sections);
  const fieldPlan = sanitizeFields(params.includeFields, params.excludeFields, preset.fields);
  const summary = params.summary && typeof params.summary === "object" ? params.summary : summarizeRecords(rawRecords);
  const viewRecords = rawRecords.map((record) => projectRecord(record, fieldPlan.effectiveFields));

  const sectionPayload = {};
  for (const section of sectionPlan.effective) {
    sectionPayload[section] = pickSectionPayload(section, {
      summary,
      domainInsights: params.domainInsights,
      warnings: params.warnings,
      requiredActions: params.requiredActions,
      runtimeStats: params.runtimeStats,
      runMeta: params.runMeta
    });
  }

  const runMeta = params.runMeta && typeof params.runMeta === "object" ? { ...params.runMeta } : null;

  return {
    schema: OUTPUT_SCHEMA,
    schemaVersion: OUTPUT_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    outputProfile: resolved.outputProfile,
    outputProfileSource: resolved.source,
    clientProfile: resolved.clientProfile,
    sections: {
      requested: sectionPlan.requested,
      effective: sectionPlan.effective,
      payload: sectionPayload
    },
    fields: fieldPlan,
    view: {
      summary,
      records: viewRecords
    },
    runMeta,
    rawNormalized: rawRecords
  };
}

function csvEscape(value) {
  if (value == null) return "";
  const text = String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function renderCsv(bundle) {
  const fields = bundle && bundle.fields && Array.isArray(bundle.fields.effectiveFields)
    ? bundle.fields.effectiveFields
    : ["resourceType", "resourceId", "profile", "region", "state"];
  const records = bundle && bundle.view && Array.isArray(bundle.view.records) ? bundle.view.records : [];
  const lines = [fields.join(",")];
  for (const record of records) {
    lines.push(fields.map((field) => csvEscape(record[field])).join(","));
  }
  return lines.join("\n");
}

function renderJson(bundle) {
  return JSON.stringify(bundle, null, 2);
}

function markdownEscape(value) {
  return String(value == null ? "" : value).replace(/\|/g, "\\|");
}

function toDisplayValue(value) {
  if (value == null) return "";
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function renderMarkdown(bundle, templateName = "default") {
  const template = normalizeRendererTemplate(templateName);
  const summary = bundle && bundle.view && bundle.view.summary && typeof bundle.view.summary === "object"
    ? bundle.view.summary
    : {};
  const records = bundle && bundle.view && Array.isArray(bundle.view.records) ? bundle.view.records : [];
  const sections = bundle && bundle.sections && Array.isArray(bundle.sections.effective)
    ? bundle.sections.effective
    : [];
  const sectionPayload = bundle && bundle.sections && bundle.sections.payload && typeof bundle.sections.payload === "object"
    ? bundle.sections.payload
    : {};
  const fields = bundle && bundle.fields && Array.isArray(bundle.fields.effectiveFields)
    ? bundle.fields.effectiveFields
    : ["resourceType", "resourceId", "profile", "region", "state"];
  const runMeta = bundle && bundle.runMeta && typeof bundle.runMeta === "object"
    ? bundle.runMeta
    : {};
  const generatedArtifacts = runMeta.generatedArtifacts && typeof runMeta.generatedArtifacts === "object"
    ? runMeta.generatedArtifacts
    : {};

  const lines = [];
  lines.push("# AWS Discovery Output");
  lines.push("");
  lines.push(`- schema: ${bundle && bundle.schema ? bundle.schema : OUTPUT_SCHEMA}`);
  lines.push(`- schemaVersion: ${bundle && bundle.schemaVersion ? bundle.schemaVersion : OUTPUT_SCHEMA_VERSION}`);
  lines.push(`- generatedAt: ${bundle && bundle.generatedAt ? bundle.generatedAt : ""}`);
  lines.push(`- outputProfile: ${bundle && bundle.outputProfile ? bundle.outputProfile : "operator"}`);
  lines.push(`- clientProfile: ${bundle && bundle.clientProfile ? bundle.clientProfile : "none"}`);
  lines.push(`- rendererTemplate: ${template}`);
  lines.push(`- rawNormalizedCount: ${bundle && Array.isArray(bundle.rawNormalized) ? bundle.rawNormalized.length : 0}`);
  lines.push("");
  lines.push("## Summary");
  lines.push("");
  lines.push("| metric | value |");
  lines.push("|---|---:|");
  lines.push(`| totalRecords | ${summary.totalRecords || 0} |`);
  lines.push(`| ssmManagedCount | ${summary.ssmManagedCount || 0} |`);
  lines.push(`| ssmOnlineCount | ${summary.ssmOnlineCount || 0} |`);
  lines.push(`| runtimeSnapshotCount | ${summary.runtimeSnapshotCount || 0} |`);
  lines.push(`| runtimeSnapshotSuccessCount | ${summary.runtimeSnapshotSuccessCount || 0} |`);
  lines.push("");

  lines.push("## Generated Artifacts");
  lines.push("");
  lines.push("| artifact | path |");
  lines.push("|---|---|");
  lines.push(`| output | ${generatedArtifacts.outputPath || (generatedArtifacts.outputChannel || "stdout")} |`);
  lines.push(`| htmlReport | ${generatedArtifacts.htmlReportPath || "off"} |`);
  lines.push(`| topology | ${generatedArtifacts.topologyPath || "off"} |`);
  lines.push(`| relationships | ${generatedArtifacts.relationshipsPath || "off"} |`);
  lines.push(`| governanceLog | ${generatedArtifacts.governanceLogPath || "off"} |`);
  lines.push(`| incidentPayload | ${generatedArtifacts.incidentPayloadPath || "off"} |`);
  lines.push("");

  if (template === "default" && sections.length) {
    lines.push("## Sections");
    lines.push("");
    for (const section of sections) {
      lines.push(`### ${section}`);
      lines.push("");
      lines.push("```json");
      lines.push(JSON.stringify(sectionPayload[section] || {}, null, 2));
      lines.push("```");
      lines.push("");
    }
  }

  lines.push("## View Records");
  lines.push("");
  lines.push(`- total: ${records.length}`);
  lines.push(`- shown: ${Math.min(records.length, 50)}`);
  lines.push("");

  const shown = records.slice(0, 50);
  if (!shown.length) {
    lines.push("_No records_");
    return lines.join("\n");
  }

  const header = `| ${fields.map((field) => markdownEscape(field)).join(" | ")} |`;
  const separator = `| ${fields.map(() => "---").join(" | ")} |`;
  lines.push(header);
  lines.push(separator);
  for (const record of shown) {
    const row = fields.map((field) => markdownEscape(toDisplayValue(record[field])));
    lines.push(`| ${row.join(" | ")} |`);
  }
  return lines.join("\n");
}

function htmlEscape(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderHtml(bundle, templateName = "default") {
  const template = normalizeRendererTemplate(templateName);
  const summary = bundle && bundle.view && bundle.view.summary && typeof bundle.view.summary === "object"
    ? bundle.view.summary
    : {};
  const records = bundle && bundle.view && Array.isArray(bundle.view.records) ? bundle.view.records : [];
  const fields = bundle && bundle.fields && Array.isArray(bundle.fields.effectiveFields)
    ? bundle.fields.effectiveFields
    : ["resourceType", "resourceId", "profile", "region", "state"];
  const sections = bundle && bundle.sections && Array.isArray(bundle.sections.effective)
    ? bundle.sections.effective
    : [];
  const sectionPayload = bundle && bundle.sections && bundle.sections.payload && typeof bundle.sections.payload === "object"
    ? bundle.sections.payload
    : {};
  const rows = records.slice(0, 200).map((record) => {
    const cells = fields.map((field) => `<td>${htmlEscape(toDisplayValue(record[field]))}</td>`).join("");
    return `<tr>${cells}</tr>`;
  }).join("");
  const sectionBlocks = sections.map((section) => {
    const payloadText = JSON.stringify(sectionPayload[section] || {}, null, 2);
    return `<details><summary>${htmlEscape(section)}</summary><pre>${htmlEscape(payloadText)}</pre></details>`;
  }).join("");
  const compactSections = template === "compact" ? "" : `<section><h2>Sections</h2>${sectionBlocks || "<p>No sections.</p>"}</section>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AWS Discovery Output</title>
  <style>
    body { font-family: "Segoe UI", "Noto Sans KR", sans-serif; margin: 20px; color: #0f172a; background: #f8fafc; }
    h1,h2 { margin: 0 0 8px; }
    .meta { background: #e2e8f0; border-radius: 8px; padding: 10px 12px; margin-bottom: 14px; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px,1fr)); gap: 8px; margin-bottom: 14px; }
    .card { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 8px 10px; }
    .k { font-size: 12px; color: #475569; }
    .v { font-size: 18px; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #cbd5e1; }
    th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 6px 8px; font-size: 12px; }
    th { background: #f1f5f9; position: sticky; top: 0; }
    .table-wrap { max-height: 520px; overflow: auto; border-radius: 8px; }
    pre { background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 8px; overflow: auto; }
    details { margin-bottom: 8px; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 6px 8px; }
    summary { cursor: pointer; font-weight: 600; }
  </style>
</head>
<body data-template="${htmlEscape(template)}">
  <h1>AWS Discovery Output</h1>
  <div class="meta">
    schema=${htmlEscape(bundle && bundle.schema ? bundle.schema : OUTPUT_SCHEMA)} /
    schemaVersion=${htmlEscape(bundle && bundle.schemaVersion ? bundle.schemaVersion : OUTPUT_SCHEMA_VERSION)} /
    outputProfile=${htmlEscape(bundle && bundle.outputProfile ? bundle.outputProfile : "operator")} /
    clientProfile=${htmlEscape(bundle && bundle.clientProfile ? bundle.clientProfile : "none")} /
    rendererTemplate=${htmlEscape(template)}
  </div>
  <div class="cards">
    <div class="card"><div class="k">totalRecords</div><div class="v">${htmlEscape(summary.totalRecords || 0)}</div></div>
    <div class="card"><div class="k">ssmManagedCount</div><div class="v">${htmlEscape(summary.ssmManagedCount || 0)}</div></div>
    <div class="card"><div class="k">ssmOnlineCount</div><div class="v">${htmlEscape(summary.ssmOnlineCount || 0)}</div></div>
    <div class="card"><div class="k">runtimeSnapshotCount</div><div class="v">${htmlEscape(summary.runtimeSnapshotCount || 0)}</div></div>
    <div class="card"><div class="k">runtimeSnapshotSuccessCount</div><div class="v">${htmlEscape(summary.runtimeSnapshotSuccessCount || 0)}</div></div>
    <div class="card"><div class="k">rawNormalizedCount</div><div class="v">${htmlEscape(bundle && Array.isArray(bundle.rawNormalized) ? bundle.rawNormalized.length : 0)}</div></div>
  </div>
  ${compactSections}
  <section>
    <h2>View Records (${htmlEscape(records.length)})</h2>
    <div class="table-wrap">
      <table>
        <thead><tr>${fields.map((field) => `<th>${htmlEscape(field)}</th>`).join("")}</tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </section>
</body>
</html>`;
}

function renderOutputBundle(format, bundle, options = {}) {
  const normalized = String(format || "json").trim().toLowerCase();
  const template = normalizeRendererTemplate(options.template || options.rendererTemplate);
  if (normalized === "csv") return renderCsv(bundle);
  if (normalized === "markdown" || normalized === "md") return renderMarkdown(bundle, template);
  if (normalized === "html") return renderHtml(bundle, template);
  return renderJson(bundle);
}

module.exports = {
  OUTPUT_SCHEMA,
  OUTPUT_SCHEMA_VERSION,
  OUTPUT_FORMATS,
  OUTPUT_SECTIONS,
  OUTPUT_FIELD_NAMES,
  OUTPUT_PROFILE_NAMES,
  OUTPUT_RENDERER_TEMPLATES,
  buildOutputBundle,
  renderOutputBundle,
  normalizeOutputProfile,
  normalizeClientProfile,
  normalizeRendererTemplate,
  detectClientProfileFromEnv
};
