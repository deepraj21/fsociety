#!/usr/bin/env node
// mr-robot — romero → mr-robot handoff.
//
// Takes a romero out-dir (with capture.har) or a bare .har, runs har-audit
// (optionally --append into an existing findings.json), and writes
// surface.json — API endpoint templates mined from the HAR for Phase 2.
//
//   Usage:
//     romero-handoff.mjs <romero-out-dir|capture.har>
//         [--findings <findings.json>]   append HAR audit into this file
//         [--out <dir>]                  write surface.json (+ copy notes)
//
//   Exit: 0 ok · 1 audit/runtime failure · 2 usage/input refusal
//
// Zero network. The HAR never leaves the machine. Phase 0: only HARs the
// user already owns (romero capture of a URL they confirmed).

import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from "node:fs";
import { join, resolve, basename, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const HAR_AUDIT = join(HERE, "har-audit.mjs");

function die(msg, code = 2) {
  process.stderr.write(`REFUSED: ${msg}\n`);
  process.stderr.write(
    "usage: romero-handoff.mjs <romero-out-dir|capture.har> [--findings <findings.json>] [--out <dir>]\n"
  );
  process.exit(code);
}

const argv = process.argv.slice(2);
let input = null;
let findingsPath = null;
let outDir = null;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--findings") {
    findingsPath = argv[++i];
    if (!findingsPath) die("--findings needs a path");
  } else if (a === "--out") {
    outDir = argv[++i];
    if (!outDir) die("--out needs a path");
  } else if (a === "-h" || a === "--help") {
    process.stdout.write(
      "romero-handoff.mjs — feed a romero capture into mr-robot (har-audit + surface map)\n" +
        "  <romero-out-dir|capture.har>  source (dir must contain capture.har)\n" +
        "  --findings <findings.json>    append audit into existing findings-v1 file\n" +
        "  --out <dir>                  write surface.json here (default: beside the HAR)\n"
    );
    process.exit(0);
  } else if (a.startsWith("-")) die(`unknown flag ${a}`);
  else if (input) die("exactly one input path expected");
  else input = a;
}
if (!input) die("missing <romero-out-dir|capture.har>");

input = resolve(input);
let harPath;
if (existsSync(input) && statSync(input).isDirectory()) {
  harPath = join(input, "capture.har");
  if (!existsSync(harPath)) die(`${input} has no capture.har — run romero capture first`);
  if (!outDir) outDir = input;
} else if (existsSync(input) && input.endsWith(".har")) {
  harPath = input;
  if (!outDir) outDir = dirname(harPath);
} else {
  die(`${input} is not a romero out-dir or .har file`);
}

outDir = resolve(outDir);
mkdirSync(outDir, { recursive: true });

// ---- surface map from HAR (Phase 2 feed) ---------------------------------
let har;
try {
  har = JSON.parse(readFileSync(harPath, "utf8"));
} catch (e) {
  die(`cannot parse HAR ${harPath}: ${e.message}`);
}
const entries = Array.isArray(har?.log?.entries) ? har.log.entries : null;
if (!entries) die(`${harPath} missing log.entries[]`);

function templateUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  // collapse UUID / numeric / hex-ish path segments
  const path = u.pathname
    .split("/")
    .map((seg) => {
      if (!seg) return seg;
      if (/^\d+$/.test(seg)) return "{id}";
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return "{uuid}";
      if (/^[0-9a-f]{16,}$/i.test(seg)) return "{hex}";
      return seg;
    })
    .join("/");
  return `${u.origin}${path}`;
}

const byKey = new Map();
for (const e of entries) {
  const method = String(e?.request?.method || "GET").toUpperCase();
  const url = e?.request?.url;
  if (!url) continue;
  const tmpl = templateUrl(url);
  if (!tmpl) continue;
  const status = Number(e?.response?.status) || 0;
  const mime = String(e?.response?.content?.mimeType || "");
  const key = `${method} ${tmpl}`;
  const row = byKey.get(key) || {
    method,
    template: tmpl,
    count: 0,
    statuses: {},
    mimeTypes: new Set(),
    sample: url,
  };
  row.count += 1;
  row.statuses[status] = (row.statuses[status] || 0) + 1;
  if (mime) row.mimeTypes.add(mime.split(";")[0].trim());
  byKey.set(key, row);
}

const endpoints = [...byKey.values()]
  .map((r) => ({
    method: r.method,
    template: r.template,
    count: r.count,
    statuses: r.statuses,
    mimeTypes: [...r.mimeTypes].sort(),
    sample: r.sample,
  }))
  .sort((a, b) => b.count - a.count || a.template.localeCompare(b.template));

const surface = {
  schema: "mr-robot-romero-surface-v1",
  source_har: harPath,
  generated_at: new Date().toISOString(),
  entry_count: entries.length,
  endpoint_count: endpoints.length,
  endpoints,
  notes: [
    "Feed these templates into Phase 2 enumeration (diff vs source routes).",
    "Run har-audit findings through score.mjs / report.mjs after --findings append.",
    "Active probes still require Phase 0 (localhost + user confirmation).",
  ],
};

const surfacePath = join(outDir, "surface.json");
writeFileSync(surfacePath, JSON.stringify(surface, null, 2) + "\n");
process.stderr.write(
  `[romero-handoff] surface: ${endpoints.length} endpoint template(s) from ${entries.length} entr${entries.length === 1 ? "y" : "ies"} → ${surfacePath}\n`
);

// ---- har-audit -----------------------------------------------------------
if (!existsSync(HAR_AUDIT)) die(`missing ${HAR_AUDIT}`);

let targetFindings = findingsPath ? resolve(findingsPath) : join(outDir, "findings.json");

if (!findingsPath && !existsSync(targetFindings)) {
  // seed an empty findings-v1 so --append always has a home
  writeFileSync(
    targetFindings,
    JSON.stringify(
      {
        schema: "mr-robot-findings-v1",
        target: `romero:${basename(dirname(harPath))}`,
        generated_at: new Date().toISOString(),
        mode: "passive",
        coverage: {},
        scanners: [],
        counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        findings: [],
      },
      null,
      2
    ) + "\n"
  );
}

const audit = spawnSync(process.execPath, [HAR_AUDIT, "--append", targetFindings, harPath], {
  encoding: "utf8",
});
if (audit.stderr) process.stderr.write(audit.stderr);
if (audit.status !== 0) {
  process.stderr.write(`[romero-handoff] har-audit failed (exit ${audit.status})\n`);
  process.exit(1);
}

process.stderr.write(`[romero-handoff] findings appended → ${targetFindings}\n`);
process.stderr.write(
  `[romero-handoff] next: node skills/mr-robot/scripts/score.mjs ${targetFindings}\n`
);
process.exit(0);
