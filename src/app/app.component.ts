import { Component, computed, signal } from "@angular/core";
import { AdditionalToolsComponent, ExtraToolId } from "./additional-tools.component";

type ToolId = "overview" | "json" | "base64" | "number" | ExtraToolId;
type BaseKey = "binary" | "octal" | "decimal" | "hexadecimal";
type JsonMode = "pretty" | "minify";
type Theme = "light" | "dark";

interface Tool {
  id: Exclude<ToolId, "overview">;
  title: string;
  description: string;
  category: string;
  symbol: string;
}

const TOOLS: Tool[] = [
  {
    id: "json",
    title: "JSON Formatter",
    description: "Format, minify, and validate JSON.",
    category: "Formatters",
    symbol: "{}",
  },
  {
    id: "base64",
    title: "Base64 Encoder",
    description: "Encode or decode UTF-8 text.",
    category: "Encoders",
    symbol: "64",
  },
  {
    id: "number",
    title: "Number Base",
    description: "Convert binary, octal, decimal, and hex.",
    category: "Converters",
    symbol: "01",
  },
  { id: "xml", title: "XML Formatter", description: "Format, minify, and validate XML.", category: "Formatters", symbol: "<>" },
  { id: "json-xml", title: "JSON to XML", description: "Convert JSON values into structured XML.", category: "Converters", symbol: "{↦}" },
  { id: "json-csv", title: "JSON ↔ CSV", description: "Convert JSON arrays and CSV files.", category: "Converters", symbol: "↔" },
  { id: "jwt-analyzer", title: "JWT Analyzer", description: "Decode token claims and expiration.", category: "Security", symbol: "JWT" },
  { id: "jwt-debugger", title: "JWT Debugger", description: "Inspect each encoded JWT section.", category: "Security", symbol: "⋮" },
  { id: "timestamp", title: "Timestamp Converter", description: "Convert Unix timestamps and dates.", category: "Converters", symbol: "◷" },
  { id: "text-transform", title: "Text Transformer", description: "Change case, encode, and reshape text.", category: "Text", symbol: "Aa" },
  { id: "hash", title: "Hash Generator", description: "Generate MD5, SHA-1, SHA-256, and SHA-512 hashes.", category: "Security", symbol: "#" },
  { id: "color", title: "Color Converter", description: "Convert colors across common color spaces.", category: "Converters", symbol: "◉" },
  { id: "guid", title: "UUID Generator", description: "Generate UUID v4 and v7 values in .NET formats.", category: "Generators", symbol: "◇" },
  { id: "lorem", title: "Lorem Ipsum", description: "Generate placeholder paragraphs.", category: "Generators", symbol: "¶" },
  { id: "url-parser", title: "URL Parser", description: "Inspect URL components and query values.", category: "Analyzers", symbol: "↗" },
  { id: "regex", title: "Regex Tester", description: "Test patterns and inspect matches.", category: "Analyzers", symbol: ".*" },
  { id: "cron", title: "Cron Parser", description: "Understand schedules and upcoming runs.", category: "Analyzers", symbol: "◴" },
  { id: "encoding", title: "Encoding Detector", description: "Inspect a file's text encoding and BOM.", category: "Analyzers", symbol: "UTF" },
  { id: "windows-cleaner", title: "Windows Cleaner", description: "Review and clean temporary caches.", category: "System", symbol: "⌫" },
];

const EXTRA_TOOL_IDS = new Set<string>([
  "xml", "json-xml", "json-csv", "jwt-analyzer", "jwt-debugger", "timestamp",
  "text-transform", "hash", "color", "guid", "lorem", "url-parser",
  "regex", "cron", "encoding", "windows-cleaner",
]);

function isExtraTool(id: ToolId): id is ExtraToolId {
  return EXTRA_TOOL_IDS.has(id);
}

function isWindowsHost(): boolean {
  return typeof navigator !== "undefined" && /windows/i.test(navigator.userAgent);
}

const BASES: { key: BaseKey; label: string; radix: number; placeholder: string }[] = [
  { key: "binary", label: "Binary", radix: 2, placeholder: "e.g. 11111111" },
  { key: "octal", label: "Octal", radix: 8, placeholder: "e.g. 377" },
  { key: "decimal", label: "Decimal", radix: 10, placeholder: "e.g. 255" },
  { key: "hexadecimal", label: "Hexadecimal", radix: 16, placeholder: "e.g. FF or 0xFF" },
];

@Component({
  selector: "app-root",
  imports: [AdditionalToolsComponent],
  templateUrl: "./app.component.html",
})
export class AppComponent {
  readonly tools = TOOLS.filter((tool) => tool.id !== "windows-cleaner" || isWindowsHost());
  readonly bases = BASES;
  readonly theme = signal<Theme>(this.loadTheme());
  readonly activeTool = signal<ToolId>("overview");
  readonly selectedExtraTool = computed(() => {
    const active = this.activeTool();
    return isExtraTool(active) ? active : null;
  });
  readonly searchTerm = signal("");
  readonly activeToolInfo = computed(() =>
    this.tools.find((tool) => tool.id === this.activeTool()),
  );
  readonly filteredTools = computed(() => {
    const query = this.searchTerm().trim().toLowerCase();
    return query
      ? this.tools.filter(
          (tool) =>
            tool.title.toLowerCase().includes(query) ||
            tool.description.toLowerCase().includes(query) ||
            tool.category.toLowerCase().includes(query),
        )
      : this.tools;
  });

  readonly jsonInput = signal("");
  readonly jsonOutput = signal("");
  readonly jsonError = signal("");
  readonly jsonMode = signal<JsonMode>("pretty");
  readonly jsonCopied = signal(false);

  readonly base64Input = signal("");
  readonly base64Output = signal("");
  readonly base64Error = signal("");
  readonly base64Mode = signal<"encode" | "decode">("encode");
  readonly base64Copied = signal(false);

  readonly baseValues = signal<Record<BaseKey, string>>({
    binary: "",
    octal: "",
    decimal: "",
    hexadecimal: "",
  });
  readonly baseError = signal("");

  toggleTheme(): void {
    const nextTheme = this.theme() === "dark" ? "light" : "dark";
    this.theme.set(nextTheme);

    try {
      localStorage.setItem("devtoolbox-theme", nextTheme);
    } catch (error) {
      console.error("Could not save the theme preference.", error);
    }
  }

  selectTool(tool: ToolId): void {
    this.activeTool.set(tool);
    this.searchTerm.set("");
    this.jsonCopied.set(false);
    this.base64Copied.set(false);
  }

  formatJson(): void {
    this.jsonError.set("");
    this.jsonCopied.set(false);
    if (!this.jsonInput().trim()) {
      this.jsonOutput.set("");
      this.jsonError.set("Enter JSON to format.");
      return;
    }

    try {
      const parsed: unknown = JSON.parse(this.jsonInput());
      this.jsonOutput.set(
        this.jsonMode() === "pretty"
          ? JSON.stringify(parsed, null, 2)
          : JSON.stringify(parsed),
      );
    } catch (error) {
      this.jsonOutput.set("");
      this.jsonError.set(
        error instanceof Error ? error.message : "The input is not valid JSON.",
      );
    }
  }

  clearJson(): void {
    this.jsonInput.set("");
    this.jsonOutput.set("");
    this.jsonError.set("");
    this.jsonCopied.set(false);
  }

  async copyJson(): Promise<void> {
    this.jsonCopied.set(false);
    try {
      await navigator.clipboard.writeText(this.jsonOutput());
      this.jsonCopied.set(true);
    } catch {
      this.jsonError.set("Clipboard access is unavailable. Select and copy the output instead.");
    }
  }

  runBase64(): void {
    this.base64Error.set("");
    this.base64Copied.set(false);
    try {
      if (this.base64Mode() === "encode") {
        this.base64Output.set(this.encodeBase64(this.base64Input()));
      } else {
        const decoded = atob(this.base64Input().trim());
        const bytes = Uint8Array.from(decoded, (character) => character.charCodeAt(0));
        this.base64Output.set(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      }
    } catch {
      this.base64Output.set("");
      this.base64Error.set(
        this.base64Mode() === "encode"
          ? "Unable to encode this input."
          : "Invalid Base64 or the decoded bytes are not valid UTF-8.",
      );
    }
  }

  async copyBase64(): Promise<void> {
    this.base64Copied.set(false);
    try {
      await navigator.clipboard.writeText(this.base64Output());
      this.base64Copied.set(true);
    } catch {
      this.base64Error.set("Clipboard access is unavailable. Select and copy the output instead.");
    }
  }

  swapBase64Mode(): void {
    const output = this.base64Output();
    this.setBase64Mode(this.base64Mode() === "encode" ? "decode" : "encode");
    this.base64Input.set(output);
  }

  setBase64Mode(mode: "encode" | "decode"): void {
    if (this.base64Mode() === mode) return;
    this.base64Mode.set(mode);
    this.base64Output.set("");
    this.base64Error.set("");
    this.base64Copied.set(false);
  }

  updateBase(key: BaseKey, input: string): void {
    this.baseError.set("");
    this.baseValues.update((values) => ({ ...values, [key]: input }));
    if (!input.trim()) {
      this.baseValues.set({ binary: "", octal: "", decimal: "", hexadecimal: "" });
      return;
    }

    try {
      const value = this.parseBase(input, BASES.find((base) => base.key === key)!.radix);
      this.baseValues.set({
        binary: value.toString(2),
        octal: value.toString(8),
        decimal: value.toString(10),
        hexadecimal: value.toString(16).toUpperCase(),
      });
    } catch (error) {
      this.baseValues.set({ binary: "", octal: "", decimal: "", hexadecimal: "", [key]: input });
      this.baseError.set(
        error instanceof Error ? error.message : `Enter a valid ${key} integer.`,
      );
    }
  }

  private encodeBase64(value: string): string {
    const bytes = new TextEncoder().encode(value);
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
    }
    return btoa(binary);
  }

  private parseBase(input: string, radix: number): bigint {
    let value = input.trim();
    let sign = 1n;
    if (value.startsWith("-") || value.startsWith("+")) {
      if (value[0] === "-") sign = -1n;
      value = value.slice(1);
    }
    if (radix === 16 && /^0x/i.test(value)) value = value.slice(2);
    if (!value) throw new Error("Enter at least one digit.");

    const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    let result = 0n;
    for (const character of value.toLowerCase()) {
      const digit = digits.indexOf(character);
      if (digit < 0 || digit >= radix) {
        throw new Error(`Use only valid base-${radix} digits.`);
      }
      result = result * BigInt(radix) + BigInt(digit);
    }
    return result * sign;
  }

  private loadTheme(): Theme {
    try {
      return localStorage.getItem("devtoolbox-theme") === "light" ? "light" : "dark";
    } catch (error) {
      console.error("Could not load the saved theme preference.", error);
      return "dark";
    }
  }
}
