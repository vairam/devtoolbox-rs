# Devtoolbox

Devtoolbox is an offline-first desktop application for everyday developer utilities. It is built with Angular, Tauri 2, Rust, and DaisyUI. All 19 tools are accessible from a searchable navigation sidebar, with a persistent light/dark theme switch.

## Screenshots

### Main page

![Devtoolbox main page](screenshots/overview.png)

### JSON Formatter

![JSON Formatter with formatted sample output](screenshots/json-formatter.png)

## Features

### Formatters

- **JSON Formatter** — Validate JSON and pretty-print it with two-space indentation or minify it.
- **XML Formatter** — Validate XML, pretty-print its element structure, or minify it.

### Converters

- **JSON to XML** — Convert any JSON value to XML. Objects are represented by `<property name="...">` elements, arrays by `<item>` elements, and `type` attributes preserve JSON value types. XML-sensitive characters in names and values are escaped; characters that XML 1.0 cannot represent are reported as an error.
- **JSON ↔ CSV** — Convert JSON arrays to CSV and CSV with a header row to a JSON array. Nested objects are flattened into dot-separated column names; array values are serialized as JSON. CSV output uses sorted columns and proper quoting. CSV input supports quoted fields, escaped quotes, and embedded newlines; numeric, boolean, and `null` values are inferred where possible. Includes direction swap, copy, and validation feedback.
- **Base64 ↔ UTF-8** — Encode text as Base64 or decode Base64 to UTF-8, with validation for invalid Base64 and invalid decoded text.
- **Unix Timestamp Converter** — Convert timestamps in seconds or milliseconds to UTC and local date/time. Convert a selected local date/time to Unix seconds and milliseconds.
- **Number Base Converter** — Convert signed integers between binary, octal, decimal, and hexadecimal. Editing any field updates the others immediately. Hex input accepts an optional `0x` prefix; values use arbitrary-precision integer arithmetic.
- **Color Converter** — Use a color picker or enter `#RGB`, `#RRGGBB`, `#RGBA`, or `#AARRGGBB`. View and copy HEX, HEX with alpha, RGB, RGBA, HSL, HSLA, HSB/HSV, HWB, and CMYK values.

### Token tools

- **JWT Analyzer** — Decode a token's header and payload locally; show issuer, subject, audience, issued-at, not-before, and expiration metadata when present, and report whether it is expired.
- **JWT Debugger** — Show the header, payload, and encoded signature in a split-panel view as the token is edited.
- **Hash Generator** — Generate lowercase hexadecimal MD5, SHA-1, SHA-256, or SHA-512 digests for text. MD5 and SHA-1 are legacy algorithms and should not be used for password storage or security decisions.

JWT tools only decode token contents. They do **not** verify signatures, validate claims, or establish that a token is trustworthy.

### Text and analyzers

- **Text Transformer** — Convert to upper/lower case, PascalCase, camelCase, snake_case, or kebab-case; reverse text; remove whitespace; and URL-encode or URL-decode it.
- **URL Parser** — Parse an absolute URL into scheme, host, port, path, query, and fragment. Display query parameters separately with decoded values.
- **Regex Tester** — Test a regular expression against text in real time, highlight matches, and show match counts, positions, and capture groups. Supports case-insensitive, multiline, and dot-all options; invalid patterns are reported.
- **Cron Parser** — Parse five-field numeric Cron expressions and explain each field. Supports `*`, `?`, step values (`/`), ranges (`-`), and lists (`,`), with field-range validation, a plain-language summary, and up to five estimated upcoming runs in local time.
- **File Encoding Detector** — Select or drop a file to analyze its encoding. Detects UTF-8, UTF-16 LE/BE, and UTF-32 LE/BE BOMs; checks ASCII, UTF-8 validity, BOM-less UTF-16 null-byte patterns, binary control bytes, and Windows-1252 as a low-confidence fallback. Displays confidence, BOM, code page, file size, modification time, and a recommendation.

Encoding detection examines the first 8 KiB of a file. It is heuristic for files without a BOM, so ambiguous results (especially the Windows-1252 fallback) should be verified. The browser-provided filename or relative path is shown; the detector does not expose an absolute path.

### Generators

- **UUID Generator** — Generate UUID v4 (random) or UUID v7 (time-ordered, with the current Unix-millisecond timestamp). View and copy the values in .NET formats N, D, B, P, and X, plus Base64 and uppercase N/D variants. Uses the platform cryptographic random-number generator.
- **Lorem Ipsum Generator** — Generate 1, 3, 5, or 10 paragraphs, or choose a custom count from 1 to 50. Text is generated locally from the app's built-in sentence set.

### Windows Cleaner

The cleaner scans approved local temporary and cache locations, previews eligible files, and only deletes individually selected scan results after an explicit confirmation. A scan does not delete anything.

- Toggle scan locations: user temporary files; system temporary files; Windows Prefetch; Chrome, Edge, and Firefox caches; macOS user caches; and Windows Recycle Bin metadata.
- Recycle Bin metadata scanning is off by default. It scans metadata files and does not provide a general-purpose Recycle Bin restore or empty operation.
- Review file paths, categories, sizes, and statuses in a sortable, multi-select grid. Select all or deselect all, and see total and selected file counts and sizes.
- Locked or inaccessible items are reported and skipped. Cleanup reports deleted files and failures.
- The Rust backend restricts deletion to files returned by the latest scan under approved roots, revalidates root containment, and does not follow symbolic links.

Platform availability depends on the operating system: Windows supports user/system temporary files, Prefetch, browser caches, and optional Recycle Bin metadata; macOS supports user/system temporary locations and browser/user caches. Browser cache directories are discovered locally. Other operating systems do not have platform-specific cleaner roots configured.

## Privacy

Tool input and processing stay on the device; no tool sends data to a remote service. The application does not require an account or external API for its utilities. The file encoding detector reads a local file sample, and the cleaner reads or removes local files only from its approved scan roots and only after the user selects them and confirms cleanup.

## Development

### Requirements

- Bun
- Rust toolchain
- Platform prerequisites for Tauri 2 development (see the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your operating system)

### Install and run

Install JavaScript dependencies:

```sh
bun install
```

Run the Angular development server:

```sh
bun run start
```

Run the desktop application:

```sh
bun run tauri dev
```

### Build and test

Build the Angular frontend:

```sh
bun run build
```

Run Rust tests:

```sh
cargo test --manifest-path src-tauri/Cargo.toml
```

Build the desktop application with Tauri:

```sh
bun run tauri build
```
