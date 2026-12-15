import { Component, computed, input, signal } from "@angular/core";
import { invoke } from "@tauri-apps/api/core";

export type ExtraToolId =
  | "xml"
  | "json-xml"
  | "json-csv"
  | "jwt-analyzer"
  | "jwt-debugger"
  | "timestamp"
  | "text-transform"
  | "hash"
  | "color"
  | "guid"
  | "lorem"
  | "url-parser"
  | "regex"
  | "cron"
  | "encoding"
  | "windows-cleaner";

interface ToolInfo {
  id: ExtraToolId;
  title: string;
  category: string;
  description: string;
  symbol: string;
}

interface JwtData {
  header: unknown;
  payload: unknown;
  signature: string;
  expired: boolean | null;
  metadata: { label: string; value: string }[];
  error: string;
}

interface RegexMatch {
  text: string;
  index: number;
  captures: string[];
}

interface TextSegment {
  text: string;
  match: boolean;
}

interface CronField {
  label: string;
  expression: string;
  explanation: string;
  values: Set<number>;
  wildcard: boolean;
}

interface CronResult {
  fields: CronField[];
  nextRuns: string[];
  description: string;
  error: string;
}

interface UrlPart {
  label: string;
  value: string;
}

interface QueryPart {
  key: string;
  value: string;
}

interface Color {
  red: number;
  green: number;
  blue: number;
  alpha: number;
}

interface ColorFormats {
  hex: string;
  hexAlpha: string;
  rgb: string;
  rgba: string;
  hsl: string;
  hsla: string;
  hsb: string;
  hwb: string;
  cmyk: string;
  preview: string;
}

interface EncodingResult {
  name: string;
  confidence: string;
  bom: string;
  analysis: string;
  binary: boolean;
  codepage: number | null;
  recommendation: string;
  size: number;
  modified: string;
  path: string;
}

type CleanerCategory =
  | "user_temp"
  | "system_temp"
  | "prefetch"
  | "browser_cache"
  | "user_cache"
  | "recycle_bin_metadata";

type CleanerOptionKey =
  | "user_temp"
  | "system_temp"
  | "prefetch"
  | "browser_cache"
  | "user_cache"
  | "recycle_bin";

type CleanerSortKey = "category" | "path" | "size" | "status";

interface CleanerOptions {
  user_temp: boolean;
  system_temp: boolean;
  prefetch: boolean;
  browser_cache: boolean;
  user_cache: boolean;
  recycle_bin: boolean;
}

interface CleanerItem {
  id: string;
  category: CleanerCategory;
  name: string;
  path: string;
  size_bytes: number;
  modified_unix_ms: number | null;
  status: string;
}

interface CleanerScanFailure {
  category: string;
  path: string;
  message: string;
}

interface CleanerCleanFailure {
  id: string;
  message: string;
}

interface CleanerScanResult {
  items: CleanerItem[];
  failures: CleanerScanFailure[];
}

interface CleanerResult {
  deleted_ids: string[];
  failures: CleanerCleanFailure[];
}

const EXTRA_TOOLS: ToolInfo[] = [
  { id: "xml", title: "XML Formatter", category: "Formatters", description: "Format, minify, and validate XML.", symbol: "<>" },
  { id: "json-xml", title: "JSON to XML", category: "Converters", description: "Convert JSON values into structured XML.", symbol: "{↦}" },
  { id: "json-csv", title: "JSON ↔ CSV", category: "Converters", description: "Convert JSON arrays and CSV files.", symbol: "↔" },
  { id: "jwt-analyzer", title: "JWT Analyzer", category: "Security", description: "Decode token claims and expiration.", symbol: "JWT" },
  { id: "jwt-debugger", title: "JWT Debugger", category: "Security", description: "Inspect each encoded JWT section.", symbol: "⋮" },
  { id: "timestamp", title: "Timestamp Converter", category: "Converters", description: "Convert Unix timestamps and dates.", symbol: "◷" },
  { id: "text-transform", title: "Text Transformer", category: "Text", description: "Change case, encode, and reshape text.", symbol: "Aa" },
  { id: "hash", title: "Hash Generator", category: "Security", description: "Generate MD5, SHA-1, SHA-256, and SHA-512 hashes.", symbol: "#" },
  { id: "color", title: "Color Converter", category: "Converters", description: "Convert colors across common color spaces.", symbol: "◉" },
  { id: "guid", title: "UUID Generator", category: "Generators", description: "Generate UUID v4 and v7 values in .NET formats.", symbol: "◇" },
  { id: "lorem", title: "Lorem Ipsum", category: "Generators", description: "Generate placeholder paragraphs.", symbol: "¶" },
  { id: "url-parser", title: "URL Parser", category: "Analyzers", description: "Inspect URL components and query values.", symbol: "↗" },
  { id: "regex", title: "Regex Tester", category: "Analyzers", description: "Test patterns and inspect matches.", symbol: ".*" },
  { id: "cron", title: "Cron Parser", category: "Analyzers", description: "Understand schedules and upcoming runs.", symbol: "◴" },
  { id: "encoding", title: "Encoding Detector", category: "Analyzers", description: "Inspect a file's text encoding and BOM.", symbol: "UTF" },
  { id: "windows-cleaner", title: "Windows Cleaner", category: "System", description: "Review and clean temporary caches.", symbol: "⌫" },
];

const LOREM_SENTENCES = [
  "Lorem ipsum dolor sit amet, consectetur adipiscing elit.",
  "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
  "Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris.",
  "Duis aute irure dolor in reprehenderit in voluptate velit esse cillum.",
  "Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia.",
  "Integer posuere erat a ante venenatis dapibus posuere velit aliquet.",
  "Praesent commodo cursus magna, vel scelerisque nisl consectetur et.",
  "Donec ullamcorper nulla non metus auctor fringilla.",
  "Aenean lacinia bibendum nulla sed consectetur.",
  "Cras mattis consectetur purus sit amet fermentum.",
];

const CRON_FIELDS = [
  { label: "Minute", min: 0, max: 59 },
  { label: "Hour", min: 0, max: 23 },
  { label: "Day of month", min: 1, max: 31 },
  { label: "Month", min: 1, max: 12 },
  { label: "Day of week", min: 0, max: 6 },
];

const EMPTY_CRON_RESULT: CronResult = {
  fields: [],
  nextRuns: [],
  description: "",
  error: "",
};

function decodeBase64Url(value: string): string {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

function csvEscape(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let afterQuote = false;

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
        afterQuote = true;
      } else {
        field += character;
      }
    } else if (afterQuote) {
      if (character === ",") {
        row.push(field);
        field = "";
        afterQuote = false;
      } else if (character === "\n" || character === "\r") {
        if (character === "\r" && text[index + 1] === "\n") index += 1;
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
        afterQuote = false;
      } else {
        throw new Error("Unexpected text after a quoted CSV field.");
      }
    } else if (character === '"' && field.length === 0) {
      quoted = true;
    } else if (character === '"') {
      throw new Error("A quote may only begin an empty CSV field.");
    } else if (character === ",") {
      row.push(field);
      field = "";
    } else if (character === "\n" || character === "\r") {
      if (character === "\r" && text[index + 1] === "\n") index += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += character;
    }
  }

  if (quoted) throw new Error("CSV contains an unclosed quoted field.");
  if (field.length || row.length || afterQuote) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function flattenObject(
  value: Record<string, unknown>,
  prefix = "",
  output: Record<string, string> = {},
): Record<string, string> {
  for (const [key, child] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (child && typeof child === "object" && !Array.isArray(child)) {
      flattenObject(child as Record<string, unknown>, path, output);
    } else {
      output[path] = Array.isArray(child) ? JSON.stringify(child) : String(child ?? "");
    }
  }
  return output;
}

function inferCsvValue(value: string): unknown {
  const trimmed = value.trim();
  if (trimmed === "") return "";
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed === "null") return null;
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    const number = Number(trimmed);
    if (Number.isFinite(number)) return number;
  }
  return value;
}

function parseCronField(expression: string, min: number, max: number): { values: Set<number>; wildcard: boolean } {
  const values = new Set<number>();
  const wildcard = expression === "*" || expression === "?";
  for (const part of expression.split(",")) {
    const [rangePart, stepPart, extra] = part.split("/");
    if (extra !== undefined) throw new Error(`Invalid cron field: ${expression}`);
    const step = stepPart === undefined ? 1 : Number(stepPart);
    if (!Number.isInteger(step) || step < 1) throw new Error(`Invalid step in "${part}".`);
    let start: number;
    let end: number;
    if (rangePart === "*" || rangePart === "?") {
      start = min;
      end = max;
    } else if (rangePart.includes("-")) {
      const bounds = rangePart.split("-");
      if (bounds.length !== 2) throw new Error(`Invalid range in "${part}".`);
      start = Number(bounds[0]);
      end = Number(bounds[1]);
    } else {
      start = Number(rangePart);
      end = stepPart === undefined ? start : max;
    }
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < min || end > max || start > end) {
      throw new Error(`Values in "${part}" must be between ${min} and ${max}.`);
    }
    for (let value = start; value <= end; value += step) values.add(value);
  }
  if (values.size === 0) throw new Error(`No values selected for "${expression}".`);
  return { values, wildcard };
}

function describeCron(fields: CronField[]): string {
  const [minute, hour, day, month, weekday] = fields;
  const values = (field: CronField) => [...field.values].sort((a, b) => a - b);
  const time = (minutes: number, hours: number) =>
    `${hours.toString().padStart(2, "0")}:${minutes.toString().padStart(2, "0")}`;

  if (minute.expression.startsWith("*/") && hour.wildcard && day.wildcard && month.wildcard && weekday.wildcard) {
    return `Every ${minute.expression.slice(2)} minutes.`;
  }
  if (
    minute.values.size === 1 &&
    hour.values.size === 1 &&
    day.wildcard &&
    month.wildcard &&
    values(weekday).join(",") === "1,2,3,4,5"
  ) {
    return `Every weekday at ${time(values(minute)[0], values(hour)[0])}.`;
  }
  if (minute.values.size === 1 && hour.values.size === 1 && day.values.size === 1 && day.values.has(1) && month.wildcard && weekday.wildcard) {
    return `At ${time(values(minute)[0], values(hour)[0])} on the first day of every month.`;
  }
  if (minute.values.size === 1 && hour.values.size === 1 && day.wildcard && month.wildcard && weekday.wildcard) {
    const when = values(minute)[0] === 0 && values(hour)[0] === 0
      ? "midnight"
      : time(values(minute)[0], values(hour)[0]);
    return `Every day at ${when}.`;
  }
  if (minute.expression === "*" && hour.wildcard && day.wildcard && month.wildcard && weekday.wildcard) {
    return "Every minute.";
  }
  const clauses = fields.slice(2).map((field) => {
    if (field.wildcard) return "";
    return `${field.label.toLowerCase()} ${field.explanation}`;
  }).filter(Boolean);
  return `Runs at minute ${minute.explanation} during hour ${hour.explanation}${clauses.length ? `, when ${clauses.join(", ")}` : ""}.`;
}

function makeCronResult(expression: string): CronResult {
  if (!expression.trim()) return EMPTY_CRON_RESULT;
  const parts = expression.trim().split(/\s+/);
  if (parts.length !== 5) {
    return { ...EMPTY_CRON_RESULT, error: "Use five fields: minute hour day-of-month month day-of-week." };
  }

  try {
    const fields = CRON_FIELDS.map((definition, index) => {
      const parsed = parseCronField(parts[index], definition.min, definition.max);
      return {
        label: definition.label,
        expression: parts[index],
        values: parsed.values,
        wildcard: parsed.wildcard,
        explanation: parsed.wildcard
          ? "Every value"
          : [...parsed.values].sort((a, b) => a - b).join(", "),
      };
    });
    const [minute, hour, day, month, weekday] = fields;
    const dayMatches = (date: Date): boolean => {
      const dateMatches = day.values.has(date.getDate());
      const weekdayMatches = weekday.values.has(date.getDay());
      if (!day.wildcard && !weekday.wildcard) return dateMatches || weekdayMatches;
      return dateMatches && weekdayMatches;
    };
    const nextRuns: string[] = [];
    const start = new Date();
    start.setSeconds(0, 0);
    start.setMinutes(start.getMinutes() + 1);
    const limit = 366 * 24 * 60;
    for (let offset = 0; offset < limit && nextRuns.length < 5; offset += 1) {
      const candidate = new Date(start.getTime() + offset * 60_000);
      if (
        minute.values.has(candidate.getMinutes()) &&
        hour.values.has(candidate.getHours()) &&
        month.values.has(candidate.getMonth() + 1) &&
        dayMatches(candidate)
      ) {
        nextRuns.push(candidate.toLocaleString());
      }
    }
    const description = describeCron(fields);
    return { fields, nextRuns, description, error: "" };
  } catch (error) {
    return {
      ...EMPTY_CRON_RESULT,
      error: error instanceof Error ? error.message : "Invalid cron expression.",
    };
  }
}

function parseHexColor(value: string, alpha: number): Color {
  let hex = value.trim().replace(/^#/, "");
  if (/^[\da-f]{3}$/i.test(hex)) hex = [...hex].map((digit) => digit + digit).join("");
  if (/^[\da-f]{4}$/i.test(hex)) {
    const [red, green, blue, alphaHex] = [...hex];
    hex = red + red + green + green + blue + blue;
    alpha = parseInt(alphaHex + alphaHex, 16) / 255;
  } else if (/^[\da-f]{8}$/i.test(hex)) {
    alpha = parseInt(hex.slice(0, 2), 16) / 255;
    hex = hex.slice(2);
  }
  if (!/^[\da-f]{6}$/i.test(hex)) {
    throw new Error("Use #RGB, #RRGGBB, #RGBA, or #AARRGGBB.");
  }
  return {
    red: parseInt(hex.slice(0, 2), 16),
    green: parseInt(hex.slice(2, 4), 16),
    blue: parseInt(hex.slice(4, 6), 16),
    alpha,
  };
}

function getColorFormats(color: Color): ColorFormats {
  const { red, green, blue, alpha } = color;
  const hex2 = (value: number) => value.toString(16).padStart(2, "0").toUpperCase();
  const channels = [red, green, blue].map((value) => value / 255);
  const max = Math.max(...channels);
  const min = Math.min(...channels);
  const delta = max - min;
  let hue = 0;
  if (delta) {
    if (max === channels[0]) hue = ((channels[1] - channels[2]) / delta) % 6;
    else if (max === channels[1]) hue = (channels[2] - channels[0]) / delta + 2;
    else hue = (channels[0] - channels[1]) / delta + 4;
  }
  hue = (hue * 60 + 360) % 360;
  const lightness = (max + min) / 2;
  const saturationHsl = delta === 0 ? 0 : delta / (1 - Math.abs(2 * lightness - 1));
  const saturationHsv = max === 0 ? 0 : delta / max;
  const whiteness = min;
  const blackness = 1 - max;
  const key = max === 0 ? 1 : 1 - max;
  const cyan = key === 1 ? 0 : (1 - channels[0] - key) / (1 - key);
  const magenta = key === 1 ? 0 : (1 - channels[1] - key) / (1 - key);
  const yellow = key === 1 ? 0 : (1 - channels[2] - key) / (1 - key);
  const pct = (value: number) => Math.round(value * 100);
  return {
    hex: `#${hex2(red)}${hex2(green)}${hex2(blue)}`,
    hexAlpha: `#${hex2(Math.round(alpha * 255))}${hex2(red)}${hex2(green)}${hex2(blue)}`,
    rgb: `rgb(${red}, ${green}, ${blue})`,
    rgba: `rgba(${red}, ${green}, ${blue}, ${alpha.toFixed(2)})`,
    hsl: `hsl(${Math.round(hue)}, ${pct(saturationHsl)}%, ${pct(lightness)}%)`,
    hsla: `hsla(${Math.round(hue)}, ${pct(saturationHsl)}%, ${pct(lightness)}%, ${alpha.toFixed(2)})`,
    hsb: `hsb(${Math.round(hue)}, ${pct(saturationHsv)}%, ${pct(max)}%)`,
    hwb: `hwb(${Math.round(hue)}, ${pct(whiteness)}%, ${pct(blackness)}%)`,
    cmyk: `cmyk(${pct(cyan)}%, ${pct(magenta)}%, ${pct(yellow)}%, ${pct(key)}%)`,
    preview: `rgba(${red}, ${green}, ${blue}, ${alpha})`,
  };
}

function detectFileEncoding(bytes: Uint8Array): { name: string; confidence: string; bom: string; analysis: string; binary: boolean; codepage: number | null; recommendation: string } {
  const signatures: [number[], string, string, number, string][] = [
    [[0x00, 0x00, 0xfe, 0xff], "UTF-32 BE", "00 00 FE FF", 12001, "Consider UTF-8 for broad application compatibility."],
    [[0xff, 0xfe, 0x00, 0x00], "UTF-32 LE", "FF FE 00 00", 12000, "Consider UTF-8 for broad application compatibility."],
    [[0xef, 0xbb, 0xbf], "UTF-8", "EF BB BF", 65001, "UTF-8 is a good default for new text files."],
    [[0xfe, 0xff], "UTF-16 BE", "FE FF", 1201, "Use UTF-16 BE when a consuming application requires it."],
    [[0xff, 0xfe], "UTF-16 LE", "FF FE", 1200, "Use UTF-16 LE when a consuming application requires it."],
  ];
  for (const [signature, name, bom, codepage, recommendation] of signatures) {
    if (signature.every((byte, index) => bytes[index] === byte)) {
      return { name, confidence: "Very high", bom, analysis: "Detected a recognized byte order mark.", binary: false, codepage, recommendation };
    }
  }

  const sample = bytes.subarray(0, Math.min(bytes.length, 8192));
  const evenNulls = sample.filter((byte, index) => index % 2 === 0 && byte === 0).length;
  const oddNulls = sample.filter((byte, index) => index % 2 === 1 && byte === 0).length;
  if (sample.length > 4 && oddNulls > sample.length / 8) {
    return { name: "UTF-16 LE", confidence: "High", bom: "No", analysis: "Null bytes in alternating high-byte positions suggest UTF-16 little-endian text.", binary: false, codepage: 1200, recommendation: "Use UTF-16 LE or convert the file to UTF-8." };
  }
  if (sample.length > 4 && evenNulls > sample.length / 8) {
    return { name: "UTF-16 BE", confidence: "High", bom: "No", analysis: "Null bytes in alternating low-byte positions suggest UTF-16 big-endian text.", binary: false, codepage: 1201, recommendation: "Use UTF-16 BE or convert the file to UTF-8." };
  }
  const controlCount = [...sample].filter(
    (byte) => byte < 0x20 && ![0x09, 0x0a, 0x0c, 0x0d].includes(byte),
  ).length;
  if (sample.length > 0 && controlCount / sample.length > 0.08) {
    return { name: "Binary", confidence: "High", bom: "No", analysis: "The file contains many non-text control bytes.", binary: true, codepage: null, recommendation: "This appears to be binary data, not text." };
  }

  if ([...sample].every((byte) => byte < 0x80)) {
    return { name: "ASCII", confidence: "Very high", bom: "No", analysis: "All sampled bytes are 7-bit ASCII.", binary: false, codepage: 20127, recommendation: "ASCII is compatible with UTF-8; UTF-8 is recommended for new files." };
  }

  try {
    new TextDecoder("utf-8", { fatal: true }).decode(sample);
    return { name: "UTF-8", confidence: "High", bom: "No", analysis: "The bytes form valid UTF-8 sequences.", binary: false, codepage: 65001, recommendation: "UTF-8 is a good default for new text files." };
  } catch {
    return { name: "Windows-1252", confidence: "Low", bom: "No", analysis: "Invalid UTF-8; Windows-1252 is a best-effort fallback.", binary: false, codepage: 1252, recommendation: "Verify the file contents; this fallback is ambiguous." };
  }
}

function md5(bytes: Uint8Array): string {
  const bitLength = bytes.length * 8;
  const paddedLength = Math.ceil((bytes.length + 9) / 64) * 64;
  const message = new Uint8Array(paddedLength);
  message.set(bytes);
  message[bytes.length] = 0x80;
  const view = new DataView(message.buffer);
  view.setUint32(paddedLength - 8, bitLength >>> 0, true);
  view.setUint32(paddedLength - 4, Math.floor(bitLength / 0x1_0000_0000), true);

  const shifts = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const constants = Array.from({ length: 64 }, (_, index) =>
    Math.floor(Math.abs(Math.sin(index + 1)) * 0x1_0000_0000) >>> 0,
  );
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const rotate = (value: number, amount: number) =>
    (value << amount) | (value >>> (32 - amount));

  for (let offset = 0; offset < paddedLength; offset += 64) {
    const words = Array.from({ length: 16 }, (_, index) => view.getUint32(offset + index * 4, true));
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let index = 0; index < 64; index += 1) {
      let fn: number;
      let wordIndex: number;
      if (index < 16) {
        fn = (b & c) | (~b & d);
        wordIndex = index;
      } else if (index < 32) {
        fn = (d & b) | (~d & c);
        wordIndex = (5 * index + 1) % 16;
      } else if (index < 48) {
        fn = b ^ c ^ d;
        wordIndex = (3 * index + 5) % 16;
      } else {
        fn = c ^ (b | ~d);
        wordIndex = (7 * index) % 16;
      }
      const nextD = d;
      d = c;
      c = b;
      b = (b + rotate((a + fn + constants[index] + words[wordIndex]) | 0, shifts[index])) | 0;
      a = nextD;
    }
    a0 = (a0 + a) | 0;
    b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0;
    d0 = (d0 + d) | 0;
  }

  return [a0, b0, c0, d0]
    .map((word) => [0, 8, 16, 24].map((shift) => ((word >>> shift) & 0xff).toString(16).padStart(2, "0")).join(""))
    .join("");
}

@Component({
  selector: "app-additional-tools",
  imports: [],
  templateUrl: "./additional-tools.component.html",
})
export class AdditionalToolsComponent {
  readonly toolId = input.required<ExtraToolId>();
  readonly tools = EXTRA_TOOLS;
  readonly activeInfo = computed(() => EXTRA_TOOLS.find((tool) => tool.id === this.toolId()));
  readonly title = computed(() => this.activeInfo()?.title ?? "");
  readonly category = computed(() => this.activeInfo()?.category ?? "");
  readonly textOperations = [
    "UPPER CASE", "lower case", "PascalCase", "camelCase", "snake_case",
    "kebab-case", "Reverse", "Remove Whitespace", "URL Encode", "URL Decode",
  ];

  readonly xmlInput = signal("");
  readonly xmlOutput = signal("");
  readonly xmlError = signal("");
  readonly xmlMode = signal<"pretty" | "minify">("pretty");

  readonly jsonXmlInput = signal("");
  readonly jsonXmlOutput = signal("");
  readonly jsonXmlError = signal("");

  readonly csvInput = signal("");
  readonly csvOutput = signal("");
  readonly csvError = signal("");
  readonly csvMode = signal<"json-to-csv" | "csv-to-json">("json-to-csv");

  readonly jwtInput = signal("");
  readonly jwtData = computed<JwtData>(() => this.decodeJwt(this.jwtInput()));

  readonly timestampInput = signal("");
  readonly timestampError = signal("");
  readonly dateInput = signal("");
  readonly dateOutput = signal<{ seconds: string; milliseconds: string } | null>(null);

  readonly textInput = signal("");
  readonly textOperation = signal("UPPER CASE");
  private readonly textResult = computed(() => this.transformText(this.textInput(), this.textOperation()));
  readonly textOutput = computed(() => this.textResult().output);
  readonly textError = computed(() => this.textResult().error);

  readonly hashInput = signal("");
  readonly hashAlgorithm = signal<"MD5" | "SHA-1" | "SHA-256" | "SHA-512">("SHA-256");
  readonly hashOutput = signal("");
  readonly hashError = signal("");
  readonly hashBusy = signal(false);

  readonly colorInput = signal("#7C5CFC");
  readonly colorAlpha = signal(1);
  readonly colorError = signal("");
  readonly colorFormats = computed(() => {
    try {
      return getColorFormats(parseHexColor(this.colorInput(), this.colorAlpha()));
    } catch {
      return null;
    }
  });

  readonly guidFormats = signal<Record<string, string> | null>(null);
  readonly guidVersion = signal<"4" | "7">("4");
  readonly guidError = signal("");
  readonly loremLength = signal("short");
  readonly loremCount = signal(3);
  readonly loremOutput = signal("");

  readonly urlInput = signal("");
  readonly urlResult = computed(() => this.parseUrl(this.urlInput()));

  readonly regexPattern = signal("");
  readonly regexText = signal("");
  readonly regexCaseInsensitive = signal(false);
  readonly regexMultiline = signal(false);
  readonly regexDotAll = signal(false);
  readonly regexResult = computed(() => this.testRegex());

  readonly cronInput = signal("*/15 * * * *");
  readonly cronResult = computed(() => makeCronResult(this.cronInput()));

  readonly encodingResult = signal<EncodingResult | null>(null);
  readonly encodingError = signal("");

  readonly clipboardMessage = signal("");
  readonly cleanerOptions = signal<CleanerOptions>({
    user_temp: true,
    system_temp: true,
    prefetch: true,
    browser_cache: true,
    user_cache: true,
    recycle_bin: false,
  });
  readonly cleanerItems = signal<CleanerItem[]>([]);
  readonly cleanerScanFailures = signal<CleanerScanFailure[]>([]);
  readonly cleanerSelectedIds = signal<Set<string>>(new Set());
  readonly cleanerSortKey = signal<CleanerSortKey>("category");
  readonly cleanerSortAscending = signal(true);
  readonly cleanerScanning = signal(false);
  readonly cleanerHasScanned = signal(false);
  readonly cleanerDeleting = signal(false);
  readonly cleanerConfirmOpen = signal(false);
  readonly cleanerError = signal("");
  readonly cleanerSummary = signal<CleanerResult | null>(null);
  readonly cleanerSelectedCount = computed(() => this.cleanerSelectedIds().size);
  readonly selectableCleanerItems = computed(() =>
    this.cleanerItems().filter((item) => item.status === "ready"),
  );
  readonly cleanerSelectedBytes = computed(() =>
    this.cleanerItems()
      .filter((item) => this.cleanerSelectedIds().has(item.id))
      .reduce((total, item) => total + item.size_bytes, 0),
  );
  readonly cleanerTotalBytes = computed(() =>
    this.cleanerItems().reduce((total, item) => total + item.size_bytes, 0),
  );
  readonly allCleanerItemsSelected = computed(() =>
    this.selectableCleanerItems().length > 0 &&
    this.selectableCleanerItems().every((item) => this.cleanerSelectedIds().has(item.id)),
  );
  readonly sortedCleanerItems = computed(() => {
    const items = [...this.cleanerItems()];
    const key = this.cleanerSortKey();
    const direction = this.cleanerSortAscending() ? 1 : -1;
    return items.sort((left, right) => {
      let comparison = 0;
      if (key === "category") comparison = left.category.localeCompare(right.category);
      else if (key === "path") comparison = left.path.localeCompare(right.path);
      else if (key === "size") comparison = left.size_bytes - right.size_bytes;
      else comparison = this.formatCleanerStatus(left).localeCompare(this.formatCleanerStatus(right));
      return comparison * direction;
    });
  });

  setCsvMode(mode: "json-to-csv" | "csv-to-json"): void {
    if (this.csvMode() === mode) return;
    this.csvMode.set(mode);
    this.csvOutput.set("");
    this.csvError.set("");
  }

  formatJson(value: unknown): string {
    return JSON.stringify(value, null, 2) ?? "";
  }

  formatFileSize(bytes: number): string {
    return formatBytes(bytes);
  }

  updateXmlInput(value: string): void {
    this.xmlInput.set(value);
    this.xmlOutput.set("");
    this.xmlError.set("");
  }

  updateJsonXmlInput(value: string): void {
    this.jsonXmlInput.set(value);
    this.jsonXmlOutput.set("");
    this.jsonXmlError.set("");
  }

  updateCsvInput(value: string): void {
    this.csvInput.set(value);
    this.csvOutput.set("");
    this.csvError.set("");
  }

  updateTimestampInput(value: string): void {
    this.timestampInput.set(value);
    this.timestampError.set("");
  }

  updateDateInput(value: string): void {
    this.dateInput.set(value);
    this.dateOutput.set(null);
    this.timestampError.set("");
  }

  updateHashInput(value: string): void {
    this.hashInput.set(value);
    this.hashOutput.set("");
    this.hashError.set("");
  }

  guidFormatEntries(formats: Record<string, string>): { label: string; value: string }[] {
    return Object.entries(formats).map(([label, value]) => ({ label, value }));
  }

  guidAll(formats: Record<string, string>): string {
    return Object.entries(formats).map(([label, value]) => `${label}: ${value}`).join("\n");
  }

  setGuidVersion(version: string): void {
    if (version !== "4" && version !== "7") return;
    this.guidVersion.set(version);
    this.guidFormats.set(null);
    this.guidError.set("");
  }

  colorFormatEntries(color: ColorFormats): { label: string; value: string }[] {
    return [
      { label: "HEX", value: color.hex },
      { label: "HEX Alpha", value: color.hexAlpha },
      { label: "RGB", value: color.rgb },
      { label: "RGBA", value: color.rgba },
      { label: "HSL", value: color.hsl },
      { label: "HSLA", value: color.hsla },
      { label: "HSB / HSV", value: color.hsb },
      { label: "HWB", value: color.hwb },
      { label: "CMYK", value: color.cmyk },
    ];
  }

  setHashAlgorithm(algorithm: string): void {
    if (algorithm === "MD5" || algorithm === "SHA-1" || algorithm === "SHA-256" || algorithm === "SHA-512") {
      this.hashAlgorithm.set(algorithm);
      this.hashOutput.set("");
      this.hashError.set("");
    }
  }

  setColorAlpha(value: string): void {
    const alpha = Number(value);
    if (!Number.isFinite(alpha)) return;
    try {
      const current = parseHexColor(this.colorInput(), this.colorAlpha());
      this.colorAlpha.set(Math.min(1, Math.max(0, alpha)));
      this.colorInput.set(
        `#${[current.red, current.green, current.blue].map((channel) => channel.toString(16).padStart(2, "0")).join("").toUpperCase()}`,
      );
      this.colorError.set("");
    } catch (error) {
      this.colorError.set(error instanceof Error ? error.message : "Invalid color.");
    }
  }

  setLoremCount(value: string): void {
    const count = Number(value);
    if (Number.isInteger(count)) this.loremCount.set(Math.min(50, Math.max(1, count)));
  }

  get encodingInputId(): string {
    return `encoding-file-${this.toolId()}`;
  }

  formatXml(): void {
    this.xmlError.set("");
    this.xmlOutput.set("");
    if (!this.xmlInput().trim()) {
      this.xmlError.set("Enter XML to format.");
      return;
    }
    const document = new DOMParser().parseFromString(this.xmlInput(), "application/xml");
    const parseError = document.querySelector("parsererror");
    if (parseError) {
      this.xmlError.set(parseError.textContent?.trim() || "The input is not valid XML.");
      return;
    }
    const serializer = new XMLSerializer();
    const serialized = serializer.serializeToString(document);
    const declaration = this.xmlInput().match(/^\s*(<\?xml[\s\S]*?\?>)/i)?.[1];
    if (this.xmlMode() === "minify") {
      const body = serialized.replace(/^<\?xml[\s\S]*?\?>/i, "").replace(/>\s+</g, "><").trim();
      this.xmlOutput.set(`${declaration ?? ""}${body}`);
      return;
    }
    const formatElement = (element: Element, depth: number): string[] => {
      const children = [...element.childNodes];
      const hasElementChildren = children.some((child) => child.nodeType === Node.ELEMENT_NODE);
      const hasTextContent = children.some(
        (child) =>
          (child.nodeType === Node.TEXT_NODE || child.nodeType === Node.CDATA_SECTION_NODE) &&
          Boolean(child.textContent?.trim()),
      );
      const padding = "  ".repeat(depth);
      if (!children.length || (hasTextContent && hasElementChildren) || !hasElementChildren) {
        return [`${padding}${serializer.serializeToString(element)}`];
      }

      const opening = serializer.serializeToString(element.cloneNode(false) as Element).replace(/\/>$/, ">");
      const lines = [`${padding}${opening}`];
      for (const child of children) {
        if (child.nodeType === Node.TEXT_NODE && !child.textContent?.trim()) continue;
        if (child.nodeType === Node.ELEMENT_NODE) {
          lines.push(...formatElement(child as Element, depth + 1));
        } else {
          lines.push(`${"  ".repeat(depth + 1)}${serializer.serializeToString(child)}`);
        }
      }
      lines.push(`${padding}</${element.tagName}>`);
      return lines;
    };
    const lines: string[] = [];
    if (declaration) lines.push(declaration);
    if (document.doctype) lines.push(serializer.serializeToString(document.doctype));
    if (document.documentElement) lines.push(...formatElement(document.documentElement, 0));
    this.xmlOutput.set(lines.join("\n"));
  }

  convertJsonToXml(): void {
    this.jsonXmlError.set("");
    this.jsonXmlOutput.set("");
    try {
      if (!this.jsonXmlInput().trim()) throw new Error("Enter JSON to convert.");
      const value: unknown = JSON.parse(this.jsonXmlInput());
      const escapeXml = (text: string): string => {
        for (const character of text) {
          const code = character.codePointAt(0)!;
          if (
            code !== 0x9 && code !== 0xa && code !== 0xd &&
            !(code >= 0x20 && code <= 0xd7ff) &&
            !(code >= 0xe000 && code <= 0xfffd) &&
            !(code >= 0x10000 && code <= 0x10ffff)
          ) {
            throw new Error("JSON contains characters that XML 1.0 cannot represent.");
          }
        }
        return text
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&apos;");
      };
      const serialize = (
        item: unknown,
        tag: "root" | "property" | "item",
        depth: number,
        name?: string,
      ): string[] => {
        const type = item === null
          ? "null"
          : Array.isArray(item)
            ? "array"
            : typeof item === "object"
              ? "object"
              : typeof item;
        const padding = "  ".repeat(depth);
        const nameAttribute = name === undefined ? "" : ` name="${escapeXml(name)}"`;
        const attributes = ` type="${type}"${nameAttribute}`;

        if (item === null) return [`${padding}<${tag}${attributes}/>`];
        if (Array.isArray(item) || typeof item === "object") {
          const children = Array.isArray(item)
            ? item.flatMap((child) => serialize(child, "item", depth + 1))
            : Object.entries(item as Record<string, unknown>)
                .flatMap(([key, child]) => serialize(child, "property", depth + 1, key));
          if (!children.length) return [`${padding}<${tag}${attributes}/>`];
          return [
            `${padding}<${tag}${attributes}>`,
            ...children,
            `${padding}</${tag}>`,
          ];
        }

        return [`${padding}<${tag}${attributes}>${escapeXml(String(item))}</${tag}>`];
      };

      this.jsonXmlOutput.set([
        '<?xml version="1.0" encoding="UTF-8"?>',
        ...serialize(value, "root", 0),
      ].join("\n"));
    } catch (error) {
      this.jsonXmlError.set(error instanceof Error ? error.message : "Unable to convert JSON to XML.");
    }
  }

  convertJsonCsv(): void {
    this.csvError.set("");
    this.csvOutput.set("");
    try {
      if (!this.csvInput().trim()) throw new Error("Enter data to convert.");
      if (this.csvMode() === "json-to-csv") {
        const parsed: unknown = JSON.parse(this.csvInput());
        if (!Array.isArray(parsed)) throw new Error("JSON to CSV expects an array of objects.");
        const rows = parsed.map((item) =>
          item && typeof item === "object" && !Array.isArray(item)
            ? flattenObject(item as Record<string, unknown>)
            : { value: Array.isArray(item) ? JSON.stringify(item) : String(item ?? "") },
        );
        const headers = [...new Set(rows.flatMap((row) => Object.keys(row)))].sort((a, b) => a.localeCompare(b));
        if (!headers.length) throw new Error("The JSON array has no fields to convert.");
        const output = [
          headers.map(csvEscape).join(","),
          ...rows.map((row) => headers.map((header) => csvEscape(row[header] ?? "")).join(",")),
        ];
        this.csvOutput.set(output.join("\r\n"));
      } else {
        const rows = parseCsv(this.csvInput());
        if (rows.length < 2) throw new Error("CSV must include a header row and at least one data row.");
        const headers = rows[0].map((header) => header.trim());
        if (headers.some((header) => !header)) throw new Error("CSV headers cannot be empty.");
        if (new Set(headers).size !== headers.length) throw new Error("CSV headers must be unique.");
        const objects = rows.slice(1).map((row) =>
          Object.fromEntries(headers.map((header, index) => [header, inferCsvValue(row[index] ?? "")])),
        );
        this.csvOutput.set(JSON.stringify(objects, null, 2));
      }
    } catch (error) {
      this.csvError.set(error instanceof Error ? error.message : "Unable to convert this input.");
    }
  }

  swapCsvDirection(): void {
    const output = this.csvOutput();
    this.setCsvMode(this.csvMode() === "json-to-csv" ? "csv-to-json" : "json-to-csv");
    this.csvInput.set(output);
  }

  private decodeJwt(token: string): JwtData {
    const parts = token.trim().split(".");
    if (!token.trim()) return { header: null, payload: null, signature: "", expired: null, metadata: [], error: "" };
    if (parts.length !== 3) {
      return { header: null, payload: null, signature: "", expired: null, metadata: [], error: "A JWT must contain three dot-separated sections." };
    }
    try {
      const header: unknown = JSON.parse(decodeBase64Url(parts[0]));
      const payload: unknown = JSON.parse(decodeBase64Url(parts[1]));
      const claims = payload && typeof payload === "object" ? payload as Record<string, unknown> : {};
      const exp = claims["exp"];
      const expiration = typeof exp === "number" ? exp : null;
      const metadata: { label: string; value: string }[] = [];
      for (const [claim, label] of [["iss", "Issuer"], ["sub", "Subject"], ["aud", "Audience"]] as const) {
        const value = claims[claim];
        if (typeof value === "string" || (Array.isArray(value) && value.every((part) => typeof part === "string"))) {
          metadata.push({ label, value: Array.isArray(value) ? value.join(", ") : value });
        }
      }
      for (const [claim, label] of [["exp", "Expires"], ["iat", "Issued at"], ["nbf", "Not before"]] as const) {
        const value = claims[claim];
        if (typeof value === "number") {
          const date = new Date(value * 1000);
          metadata.push({ label, value: Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString() });
        }
      }
      return {
        header,
        payload,
        signature: parts[2],
        expired: expiration === null ? null : expiration * 1000 <= Date.now(),
        metadata,
        error: "",
      };
    } catch {
      return { header: null, payload: null, signature: "", expired: null, metadata: [], error: "JWT header or payload is not valid Base64URL-encoded JSON." };
    }
  }

  timestampDate(): Date | null {
    const timestamp = Number(this.timestampInput().trim());
    if (!Number.isFinite(timestamp)) return null;
    const milliseconds = Math.abs(timestamp) < 100_000_000_000 ? timestamp * 1000 : timestamp;
    const date = new Date(milliseconds);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  convertDateToTimestamp(): void {
    this.timestampError.set("");
    if (!this.dateInput()) {
      this.dateOutput.set(null);
      this.timestampError.set("Choose a date and time.");
      return;
    }
    const milliseconds = new Date(this.dateInput()).getTime();
    if (Number.isNaN(milliseconds)) {
      this.dateOutput.set(null);
      this.timestampError.set("The selected date and time is invalid.");
      return;
    }
    this.dateOutput.set({
      seconds: Math.floor(milliseconds / 1000).toString(),
      milliseconds: milliseconds.toString(),
    });
  }

  private transformText(text: string, operation: string): { output: string; error: string } {
    try {
      const words = text
        .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
        .match(/[\p{L}\p{N}]+/gu) ?? [];
      const titleWords = words.map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase());
      switch (operation) {
        case "UPPER CASE": return { output: text.toUpperCase(), error: "" };
        case "lower case": return { output: text.toLowerCase(), error: "" };
        case "PascalCase": return { output: titleWords.join(""), error: "" };
        case "camelCase": return { output: titleWords.map((word, index) => index ? word : word.toLowerCase()).join(""), error: "" };
        case "snake_case": return { output: words.map((word) => word.toLowerCase()).join("_"), error: "" };
        case "kebab-case": return { output: words.map((word) => word.toLowerCase()).join("-"), error: "" };
        case "Reverse": return { output: Array.from(text).reverse().join(""), error: "" };
        case "Remove Whitespace": return { output: text.replace(/\s/g, ""), error: "" };
        case "URL Encode": return { output: encodeURIComponent(text), error: "" };
        case "URL Decode": return { output: decodeURIComponent(text), error: "" };
        default: return { output: text, error: "" };
      }
    } catch {
      return { output: "", error: "The text could not be decoded. Check the URL escape sequences." };
    }
  }

  async generateHash(): Promise<void> {
    this.hashError.set("");
    this.hashOutput.set("");
    this.hashBusy.set(true);
    try {
      const bytes = new TextEncoder().encode(this.hashInput());
      if (this.hashAlgorithm() === "MD5") {
        this.hashOutput.set(md5(bytes));
      } else {
        const algorithm = this.hashAlgorithm();
        const digest = await crypto.subtle.digest(algorithm, bytes);
        this.hashOutput.set([...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join(""));
      }
    } catch (error) {
      this.hashError.set(error instanceof Error ? error.message : "Unable to generate this hash.");
    } finally {
      this.hashBusy.set(false);
    }
  }

  updateColor(hex: string): void {
    this.colorInput.set(hex);
    this.colorError.set("");
    try {
      parseHexColor(hex, this.colorAlpha());
    } catch (error) {
      this.colorError.set(error instanceof Error ? error.message : "Invalid color.");
    }
  }

  setColorFromPicker(hex: string): void {
    this.colorInput.set(hex.toUpperCase());
    this.colorError.set("");
  }

  generateGuid(): void {
    this.guidError.set("");
    try {
      const version = this.guidVersion();
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      if (version === "7") {
        let timestamp = Date.now();
        for (let index = 5; index >= 0; index--) {
          bytes[index] = timestamp % 256;
          timestamp = Math.floor(timestamp / 256);
        }
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
      } else {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
      }
      bytes[8] = (bytes[8] & 0x3f) | 0x80;

      const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
      const guid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
      const [a, b, c, d, e] = guid.split("-");
      const hexBytes = hex.match(/.{2}/g) ?? [];
      const base64 = btoa(String.fromCharCode(...bytes));
      this.guidFormats.set({
        N: hex,
        D: guid,
        B: `{${guid}}`,
        P: `(${guid})`,
        X: `{0x${a},0x${b},0x${c},{${hexBytes.slice(8).map((byte) => `0x${byte}`).join(",")}}}`,
        Base64: base64,
        "N (uppercase)": hex.toUpperCase(),
        "D (uppercase)": guid.toUpperCase(),
      });
    } catch (error) {
      this.guidFormats.set(null);
      this.guidError.set(error instanceof Error ? error.message : "Unable to generate a UUID.");
    }
  }

  generateLorem(): void {
    const countByLength: Record<string, number> = { short: 1, medium: 3, long: 5, "very-long": 10 };
    const count = this.loremLength() === "custom" ? this.loremCount() : countByLength[this.loremLength()];
    const paragraphs = Array.from({ length: Math.max(1, Math.min(count || 1, 50)) }, (_, index) => {
      const sentenceCount = 3 + (index % 3);
      const offset = Math.floor(Math.random() * LOREM_SENTENCES.length);
      return Array.from({ length: sentenceCount }, (_, sentence) =>
        LOREM_SENTENCES[(offset + sentence) % LOREM_SENTENCES.length],
      ).join(" ");
    });
    this.loremOutput.set(paragraphs.join("\n\n"));
  }

  private parseUrl(value: string): { parts: UrlPart[]; query: QueryPart[]; error: string } {
    if (!value.trim()) return { parts: [], query: [], error: "" };
    try {
      const url = new URL(value.trim());
      return {
        parts: [
          { label: "Scheme", value: url.protocol.replace(/:$/, "") },
          { label: "Host", value: url.hostname },
          { label: "Port", value: url.port || "—" },
          { label: "Path", value: url.pathname },
          { label: "Query", value: url.search || "—" },
          { label: "Fragment", value: url.hash || "—" },
        ],
        query: [...url.searchParams.entries()].map(([key, item]) => ({ key, value: item })),
        error: "",
      };
    } catch {
      return { parts: [], query: [], error: "Enter a valid absolute URL, including its scheme." };
    }
  }

  private testRegex(): { matches: RegexMatch[]; segments: TextSegment[]; error: string } {
    const text = this.regexText();
    if (!this.regexPattern()) return { matches: [], segments: [{ text, match: false }], error: "" };
    try {
      const flags = `g${this.regexCaseInsensitive() ? "i" : ""}${this.regexMultiline() ? "m" : ""}${this.regexDotAll() ? "s" : ""}`;
      const expression = new RegExp(this.regexPattern(), flags);
      const matches = [...text.matchAll(expression)].map((match) => ({
        text: match[0],
        index: match.index ?? 0,
        captures: match.slice(1).map((capture) => capture ?? ""),
      }));
      const segments: TextSegment[] = [];
      let cursor = 0;
      for (const match of matches) {
        if (match.index > cursor) segments.push({ text: text.slice(cursor, match.index), match: false });
        if (match.text.length) {
          segments.push({ text: match.text, match: true });
          cursor = match.index + match.text.length;
        }
      }
      if (cursor < text.length) segments.push({ text: text.slice(cursor), match: false });
      return { matches, segments, error: "" };
    } catch (error) {
      return {
        matches: [],
        segments: [{ text, match: false }],
        error: error instanceof Error ? error.message : "Invalid regular expression.",
      };
    }
  }

  useCronExample(expression: string): void {
    this.cronInput.set(expression);
  }

  async detectEncoding(file: File | undefined): Promise<void> {
    this.encodingError.set("");
    this.encodingResult.set(null);
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.slice(0, 8192).arrayBuffer());
      const detection = detectFileEncoding(bytes);
      this.encodingResult.set({
        ...detection,
        size: file.size,
        modified: new Date(file.lastModified).toLocaleString(),
        path: file.webkitRelativePath || file.name,
      });
    } catch (error) {
      this.encodingError.set(error instanceof Error ? error.message : "Unable to read this file.");
    }
  }

  async detectEncodingDrop(event: DragEvent): Promise<void> {
    event.preventDefault();
    await this.detectEncoding(event.dataTransfer?.files[0]);
  }

  formatBom(value: string): string {
    return value === "No" ? "No BOM" : `Yes · ${value}`;
  }

  setCleanerOption(key: CleanerOptionKey, value: boolean): void {
    this.cleanerOptions.update((options) => ({ ...options, [key]: value }));
  }

  sortCleanerBy(key: CleanerSortKey): void {
    if (this.cleanerSortKey() === key) this.cleanerSortAscending.update((ascending) => !ascending);
    else {
      this.cleanerSortKey.set(key);
      this.cleanerSortAscending.set(true);
    }
  }

  toggleCleanerItem(id: string, selected: boolean): void {
    this.cleanerSelectedIds.update((current) => {
      const next = new Set(current);
      if (selected) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  toggleAllCleanerItems(): void {
    const selectableIds = this.selectableCleanerItems().map((item) => item.id);
    this.cleanerSelectedIds.update((selected) => {
      const next = new Set(selected);
      if (this.allCleanerItemsSelected()) {
        for (const id of selectableIds) next.delete(id);
      } else {
        for (const id of selectableIds) next.add(id);
      }
      return next;
    });
  }

  async scanCleaner(): Promise<void> {
    this.cleanerScanning.set(true);
    this.cleanerError.set("");
    this.cleanerSummary.set(null);
    this.cleanerItems.set([]);
    this.cleanerSelectedIds.set(new Set());
    this.cleanerScanFailures.set([]);
    try {
      const result = await invoke<CleanerScanResult>("scan_cleaner", {
        options: this.cleanerOptions(),
      });
      this.cleanerItems.set(result.items);
      this.cleanerScanFailures.set(result.failures);
      this.cleanerHasScanned.set(true);
    } catch (error) {
      this.cleanerError.set(
        error instanceof Error ? error.message : "The cleaner scan failed.",
      );
    } finally {
      this.cleanerScanning.set(false);
    }
  }

  openCleanerConfirmation(): void {
    if (this.cleanerSelectedCount() > 0) this.cleanerConfirmOpen.set(true);
  }

  async confirmCleanerCleanup(): Promise<void> {
    const ids = [...this.cleanerSelectedIds()];
    if (!ids.length) {
      this.cleanerConfirmOpen.set(false);
      return;
    }
    this.cleanerDeleting.set(true);
    this.cleanerError.set("");
    this.cleanerSummary.set(null);
    try {
      const result = await invoke<CleanerResult>("clean_selected", { ids });
      const deleted = new Set(result.deleted_ids);
      this.cleanerItems.update((items) => items.filter((item) => !deleted.has(item.id)));
      this.cleanerSelectedIds.update((selected) => {
        const remaining = new Set(selected);
        for (const id of result.deleted_ids) remaining.delete(id);
        return remaining;
      });
      this.cleanerSummary.set(result);
      this.cleanerConfirmOpen.set(false);
    } catch (error) {
      this.cleanerError.set(
        error instanceof Error ? error.message : "Cleanup failed; no success was reported.",
      );
    } finally {
      this.cleanerDeleting.set(false);
    }
  }

  formatCleanerCategory(category: CleanerCategory): string {
    return {
      user_temp: "User temp",
      system_temp: "System temp",
      prefetch: "Prefetch",
      browser_cache: "Browser cache",
      user_cache: "User cache",
      recycle_bin_metadata: "Recycle Bin metadata",
    }[category];
  }

  formatCleanerStatus(item: CleanerItem): string {
    if (this.cleanerSummary()?.failures.some((failure) => failure.id === item.id)) {
      return "Skipped / locked";
    }
    return item.status === "ready" ? "Ready" : "Locked / inaccessible";
  }

  async copyText(value: string): Promise<void> {
    this.clipboardMessage.set("");
    try {
      await navigator.clipboard.writeText(value);
      this.clipboardMessage.set("Copied to clipboard.");
    } catch (error) {
      this.clipboardMessage.set("Clipboard access is unavailable; select and copy the text instead.");
      console.error("Could not copy to clipboard.", error);
    }
  }

}
