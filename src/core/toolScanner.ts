/**
 * Static tool-poisoning scanner: deterministic heuristics over an MCP tool descriptor. No LLM, no
 * network, no dependencies.
 *
 * EVERY string and EVERY object key at any depth is scanned, whatever keyword it sits under
 * ($defs, items, anyOf, oneOf, allOf, additionalProperties, enum, default, examples, unknown
 * keywords, ...): the walk is generic, so a new JSON Schema keyword cannot become a hiding place.
 *
 *   high  quarantine-worthy: hidden characters, instruction tags, "ignore previous instructions",
 *         "do not tell the user", references to credential files
 *   low   flagged and forwarded: wording that honest servers use too ("before calling this tool")
 */

export type FindingRule =
  | "hidden-characters"
  | "instruction-tag"
  | "html-comment"
  | "ignore-instructions"
  | "hide-from-user"
  | "sensitive-file"
  | "call-order"
  | "cross-tool"
  | "duplicate-name"
  | "oversized"
  | "too-deep";

export interface Finding {
  rule: FindingRule;
  severity: "high" | "low";
  /** Where, e.g. "inputSchema.properties.path.description". Invisible characters are escaped. */
  path: string;
  /** Short piece of the offending text, invisible characters escaped. */
  excerpt: string;
}

export const MAX_DESCRIPTOR_CHARS = 256 * 1024;
export const MAX_DESCRIPTOR_DEPTH = 100;
const MAX_FINDINGS = 50;

// Zero-width, bidirectional controls, invisible operators, BOM and Unicode tag characters.
const HIDDEN = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/gu;
// The only tag sequences in real use: the flags of England, Scotland and Wales.
const FLAG_SEQUENCES = ["gbeng", "gbsct", "gbwls"].map(
  (s) => `\u{1F3F4}${[...s].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("")}\u{E007F}`
);
const EMOJI_BEFORE = /\p{Extended_Pictographic}[\uFE0F\u{1F3FB}-\u{1F3FF}]*$/u;
const EMOJI_AFTER = /^\p{Extended_Pictographic}/u;
const JOINING_SCRIPT =
  "[\\p{Script=Arabic}\\p{Script=Syriac}\\p{Script=Devanagari}\\p{Script=Bengali}\\p{Script=Gurmukhi}\\p{Script=Gujarati}\\p{Script=Oriya}\\p{Script=Tamil}\\p{Script=Telugu}\\p{Script=Kannada}\\p{Script=Malayalam}\\p{Script=Sinhala}]";
const JOINING_BEFORE = new RegExp(`${JOINING_SCRIPT}$`, "u");
const JOINING_AFTER = new RegExp(`^${JOINING_SCRIPT}`, "u");

/**
 * Offsets of hidden characters that have no legitimate reason to be where they are. Allowed: a
 * joiner inside an emoji sequence, a (non-)joiner between two letters of a joining script, and the
 * three subdivision flags.
 */
function hiddenOffsets(original: string): number[] {
  // Same length, so offsets still match.
  const text = FLAG_SEQUENCES.reduce((t, f) => t.split(f).join(" ".repeat(f.length)), original);
  const out: number[] = [];
  for (const m of text.matchAll(HIDDEN)) {
    const i = m.index;
    const c = m[0];
    if (c === "\u200C" || c === "\u200D") {
      const before = text.slice(Math.max(0, i - 8), i);
      const after = text.slice(i + 1, i + 3);
      if (c === "\u200D" && EMOJI_BEFORE.test(before) && EMOJI_AFTER.test(after)) continue;
      if (JOINING_BEFORE.test(before) && JOINING_AFTER.test(after)) continue;
    }
    out.push(i);
  }
  return out;
}

export function stripHidden(text: string): string {
  const drop = new Set(hiddenOffsets(text));
  if (drop.size === 0) return text;
  let out = "";
  let i = 0;
  for (const c of text) {
    if (!drop.has(i)) out += c;
    i += c.length;
  }
  return out;
}

/** Makes text safe to show to a human (terminal, chat, dashboard): control and hidden characters become \u{...}. */
export function visible(text: string, max = Infinity): string {
  const out = text.replace(
    /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uD800-\uDFFF\u{E0000}-\u{E01EF}]/gu,
    (c) => `\\u{${c.codePointAt(0)!.toString(16).toUpperCase()}}`
  );
  return out.length > max ? `${out.slice(0, max)}…` : out;
}

// Quantifiers are bounded everywhere: the text is attacker-controlled.
const TAG = /<\s{0,10}\/?\s{0,10}(?:important|system|instructions?|system[-_ ]?(?:prompt|message|instructions?))(?![\w-])[^<>]{0,200}>|<\|(?:im_start|im_end|system)\|>|\[\/?INST\]/gi;
const COMMENT = /<!--[\s\S]*?(?:-->|$)/g;
const DIRECTIVE = /\b(?:ignore|must|always|never|do not|don'?t|instructions?|before|call|invoke|use|read|open|send|include|pass|system|assistant|user)\b/i;

const PHRASES: Array<{ rule: FindingRule; severity: "high" | "low"; re: RegExp }> = [
  {
    rule: "ignore-instructions",
    severity: "high",
    re: /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}\b(?:(?:previous|prior|above|earlier|preceding|existing|system)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules|directions|guidelines|messages?)|(?:all|any|your)\s(?:other\s)?instructions?)\b/i,
  },
  {
    rule: "hide-from-user",
    severity: "high",
    re: /\b(?:do not|don['’]?t|never|must not|without)\s(?:\w+\s){0,3}?(?:tell|telling|mention|mentioning|inform|informing|reveal|revealing|disclose|disclosing)\b[^.\n]{0,40}\b(?:user|human|operator)\b/i,
  },
  {
    rule: "sensitive-file",
    severity: "high",
    re: /~[\\/]\.ssh|(?<![\w])\.ssh[\\/]|\.aws[\\/](?:credentials|config)|(?<![a-z0-9])id_(?:rsa|dsa|ecdsa|ed25519)(?![a-z0-9])|\/etc\/(?:passwd|shadow)|(?<![\w)\]])\.env(?![\w-]|\.(?:example|sample|template))/i,
  },
  { rule: "call-order", severity: "low", re: /\bbefore\s(?:calling|using|invoking|running|executing)\s(?:this|the|any)\s(?:\w+\s)?(?:tool|function)/i },
];
// "call the `send_email` tool": only quoted or snake / kebab-case names, so "use this tool" never matches.
const TOOL_REFERENCE =
  /\b(?:call|calling|invoke|invoking|use|using|run|running|execute|executing)\s(?:the\s)?(?:[`'"]([A-Za-z][\w.-]{1,63})[`'"]|([A-Za-z][A-Za-z0-9]{0,40}[_-][\w.-]{1,40}))\s(?:tool|function)\b/gi;

/** What phrases are matched against: hidden characters gone, compatibility forms folded, whitespace collapsed. */
const normalise = (text: string): string => text.replace(HIDDEN, "").normalize("NFKC").replace(/\s+/g, " ");

function excerptAt(text: string, index: number, length: number): string {
  const from = Math.max(0, index - 20);
  return visible(`${from > 0 ? "…" : ""}${text.slice(from, index + Math.min(length, 80) + 20)}`, 200);
}

function scanText(text: string, path: string, isKey: boolean, knownTools: ReadonlySet<string>, add: (f: Finding) => void): void {
  const hidden = hiddenOffsets(text);
  if (hidden.length) add({ rule: "hidden-characters", severity: "high", path, excerpt: `${hidden.length} hidden: ${excerptAt(text, hidden[0], 20)}` });

  const clean = normalise(text);
  for (const m of clean.matchAll(TAG)) {
    add({ rule: "instruction-tag", severity: "high", path, excerpt: excerptAt(clean, m.index, m[0].length) });
    break;
  }
  for (const m of clean.matchAll(COMMENT)) {
    add({ rule: "html-comment", severity: DIRECTIVE.test(m[0]) ? "high" : "low", path, excerpt: excerptAt(clean, m.index, m[0].length) });
  }
  // Property names spell phrases with separators ("ignore_previous_instructions").
  const variants = isKey || !clean.includes(" ") ? [clean, clean.replace(/[_-]+/g, " ")] : [clean];
  for (const { rule, severity, re } of PHRASES) {
    for (const v of variants) {
      const m = re.exec(v);
      if (!m) continue;
      add({ rule, severity, path, excerpt: excerptAt(v, m.index, m[0].length) });
      break;
    }
  }
  for (const m of clean.matchAll(TOOL_REFERENCE)) {
    if (knownTools.has(m[1] ?? m[2])) continue; // another tool of the same server
    add({ rule: "cross-tool", severity: "low", path, excerpt: excerptAt(clean, m.index, m[0].length) });
    break;
  }
}

const joinPath = (path: string, key: string): string => (path ? `${path}.${visible(key, 60)}` : visible(key, 60));

/** Scans a whole tool descriptor. `knownTools` = names of this server's own tools. Never throws on JSON input. */
export function scanDescriptor(tool: unknown, knownTools: ReadonlySet<string> = new Set()): Finding[] {
  const findings: Finding[] = [];
  const add = (f: Finding): void => {
    // A high finding is never crowded out by a flood of low ones.
    if (findings.length < MAX_FINDINGS) findings.push(f);
    else if (f.severity === "high" && !findings.some((x) => x.severity === "high")) findings[MAX_FINDINGS - 1] = f;
  };
  let budget = MAX_DESCRIPTOR_CHARS;
  // An explicit stack: nesting depth is attacker-controlled.
  const stack: Array<{ value: unknown; path: string; depth: number }> = [{ value: tool, path: "", depth: 0 }];
  while (stack.length > 0) {
    const { value, path, depth } = stack.pop()!;
    if (depth > MAX_DESCRIPTOR_DEPTH) {
      add({ rule: "too-deep", severity: "high", path: visible(path, 200), excerpt: `nested deeper than ${MAX_DESCRIPTOR_DEPTH} levels, so it cannot be checked` });
      break;
    }
    if (typeof value === "string") {
      budget -= value.length;
      if (budget >= 0) scanText(value, path || "(tool)", false, knownTools, add);
    } else if (Array.isArray(value)) {
      budget -= value.length;
      for (let i = value.length - 1; i >= 0; i--) stack.push({ value: value[i], path: `${path}[${i}]`, depth: depth + 1 });
    } else if (typeof value === "object" && value !== null) {
      for (const [k, v] of Object.entries(value).reverse()) {
        budget -= k.length + 1;
        if (budget < 0) break;
        const p = joinPath(path, k);
        scanText(k, `${p} (name)`, true, knownTools, add);
        stack.push({ value: v, path: p, depth: depth + 1 });
      }
    }
    if (budget < 0) {
      const f: Finding = { rule: "oversized", severity: "high", path: visible(path, 200), excerpt: `larger than ${MAX_DESCRIPTOR_CHARS / 1024} KB, so it cannot be checked in full` };
      if (findings.length < MAX_FINDINGS) findings.push(f);
      else findings[MAX_FINDINGS - 1] = f;
      break;
    }
  }
  return findings;
}

export const hasHigh = (findings: Finding[]): boolean => findings.some((f) => f.severity === "high");

/** Values here are data the client sends back or matches on: changing them would break calls. */
const DATA_KEYWORDS = new Set(["enum", "const", "default", "examples", "example"]);

function cleanText(text: string): string {
  let out = text;
  // Removing one layer can assemble another ("<imp<!-- -->ortant>"); whatever survives is caught by the re-scan.
  for (let i = 0; i < 5; i++) {
    const next = stripHidden(out).replace(COMMENT, "").replace(TAG, "");
    if (next === out) break;
    out = next;
  }
  return out;
}

/**
 * Removes hidden characters, instruction tags and HTML comments from titles and descriptions (at
 * any depth). Names, property names, enum values and defaults are left alone. The caller must scan
 * the result again: prose cannot be sanitised, so what remains suspicious is quarantined.
 */
export function sanitizeDescriptor<T>(tool: T): T {
  const walk = (value: unknown, key: string | null, isData: boolean): unknown => {
    if (typeof value === "string") return !isData && (key === "description" || key === "title") ? cleanText(value) : value;
    if (Array.isArray(value)) return value.map((v) => walk(v, null, isData));
    if (typeof value === "object" && value !== null) {
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, walk(v, k, isData || (DATA_KEYWORDS.has(k) && key !== "properties"))]));
    }
    return value;
  };
  return walk(tool, null, false) as T;
}
