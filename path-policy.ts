import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface AccessPolicy {
  checkPath(input: string, baseDir?: string): string | null;
  checkBash(command: string): string | null;
}

type Platform = typeof process.platform;

interface PolicyOptions {
  cwd?: string;
  allowedDirectories: readonly string[];
  platform?: Platform;
}

interface ShellWord {
  kind: "word";
  value: string;
}

interface ShellSeparator {
  kind: "sep";
}

type ShellToken = ShellWord | ShellSeparator;

const WORKSPACE_TOKEN = "${workspace}";
const HARMLESS_DEVICE_PATHS = new Set([
  "/dev/null",
  "/dev/stdout",
  "/dev/stderr",
  "/dev/tty",
  "nul",
]);
const HARMLESS_URL = /\b(?:https?|ftp|ssh|git):\/\/[^\s"'`|&;<>]+/g;
const ENV_REF = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*(?:\(X86\))?)\}|([A-Za-z_][A-Za-z0-9_]*(?:\(X86\))?))|%([A-Za-z_][A-Za-z0-9_]*(?:\(X86\))?)%/gi;

function apiFor(platform: Platform) {
  return platform === "win32" ? path.win32 : path.posix;
}

function isMissingPathError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

function hasUnsupportedHomeSyntax(input: string): boolean {
  return input.startsWith("~") && input !== "~" && !input.startsWith("~/") && !input.startsWith("~\\");
}

function isWindowsDriveRelative(input: string): boolean {
  return /^[A-Za-z]:(?![\\/])/.test(input);
}

function expandHome(input: string, api: typeof path.posix | typeof path.win32): string {
  if (input === "~") return os.homedir();
  if (input.startsWith("~/") || input.startsWith("~\\")) {
    return api.join(os.homedir(), input.slice(2));
  }
  return input;
}

function normalizeKey(input: string, platform: Platform): string {
  if (platform === "win32") {
    let value = input.replace(/^\\\\\?\\UNC\\/i, "\\\\").replace(/^\\\\\?\\/, "");
    value = path.win32.normalize(value).replace(/\\/g, "/").toLowerCase();
    return value.length > 3 && value.endsWith("/") ? value.slice(0, -1) : value;
  }
  const value = path.posix.normalize(input);
  return value.length > 1 && value.endsWith("/") ? value.slice(0, -1) : value;
}

function isWithin(target: string, root: string): boolean {
  return target === root || target.startsWith(root.endsWith("/") ? root : `${root}/`);
}

function parseShell(input: string): { tokens: ShellToken[]; error?: string } {
  const tokens: ShellToken[] = [];
  let value = "";
  let hasValue = false;
  let quote: "'" | '"' | null = null;
  let i = 0;

  const pushWord = () => {
    if (hasValue) {
      tokens.push({ kind: "word", value });
      value = "";
      hasValue = false;
    }
  };

  const pushSeparator = () => {
    pushWord();
    tokens.push({ kind: "sep" });
  };

  while (i < input.length) {
    const ch = input[i];

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        value += ch;
        hasValue = true;
      }
      i += 1;
      continue;
    }

    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        i += 1;
        continue;
      }
      if (ch === "`" || (ch === "$" && input[i + 1] === "(")) {
        return { tokens, error: "command substitution is not allowed in shell commands." };
      }
      if (ch === "\\") {
        const next = input[i + 1];
        if (next === '"' || next === "\\" || next === "$" || next === "`" || next === "\n") {
          if (next !== "\n") {
            value += next;
            hasValue = true;
          }
          i += 2;
          continue;
        }
      }
      value += ch;
      hasValue = true;
      i += 1;
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\r") {
      pushWord();
      i += 1;
      continue;
    }
    if (ch === "\n" || ch === ";" || ch === "|") {
      pushSeparator();
      i += input[i + 1] === ch ? 2 : 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasValue = true;
      i += 1;
      continue;
    }
    if (ch === "`" || (ch === "$" && input[i + 1] === "(")) {
      return { tokens, error: "command substitution is not allowed in shell commands." };
    }
    if ((ch === "<" || ch === ">") && input[i + 1] === "(") {
      return { tokens, error: "process substitution is not allowed in shell commands." };
    }
    if (ch === "\\") {
      if (input[i + 1] !== "\n") {
        value += input[i + 1] ?? "";
        hasValue = true;
      }
      i += 2;
      continue;
    }
    if (ch === "&") {
      pushSeparator();
      i += input[i + 1] === "&" || input[i + 1] === ">" ? 2 : 1;
      continue;
    }
    if (ch === ">" || ch === "<") {
      if (/^\d+$/.test(value)) {
        value = "";
        hasValue = false;
      }
      pushSeparator();
      i += input[i + 1] === ch ? 2 : 1;
      continue;
    }

    value += ch;
    hasValue = true;
    i += 1;
  }

  if (quote) {
    return { tokens, error: "unterminated quote in shell command." };
  }

  pushWord();
  return { tokens };
}

function extractOptionAttachedPath(word: string): string | null {
  const slashMatch = /^-[A-Za-z][A-Za-z0-9_-]*?([\\/].*)$/.exec(word);
  if (slashMatch) return slashMatch[1];
  const driveMatch = /^-[A-Za-z][A-Za-z0-9_-]*?([A-Za-z]:[\\/].*)$/.exec(word);
  return driveMatch ? driveMatch[1] : null;
}

function isAssignment(word: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(word);
}

export function createAccessPolicy(options: PolicyOptions): AccessPolicy {
  const platform = options.platform ?? process.platform;
  const api = apiFor(platform);
  const cwd = api.resolve(options.cwd ?? process.cwd());
  const configuredDirectories = options.allowedDirectories
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  const displayRoots: string[] = [];
  const allowedKeys = new Set<string>();
  const realPathCache = new Map<string, string | null>();
  let rootsInitialized = false;

  function resolveRealPath(target: string): string | null {
    const cached = realPathCache.get(target);
    if (cached !== undefined) return cached;

    let current = target;
    const rest: string[] = [];
    let resolved: string | null = null;

    for (;;) {
      try {
        const real = fs.realpathSync.native(current);
        resolved = rest.length > 0 ? api.join(real, ...rest.reverse()) : real;
        break;
      } catch (error) {
        if (!isMissingPathError(error)) break;
      }

      try {
        if (fs.lstatSync(current).isSymbolicLink()) {
          current = api.resolve(api.dirname(current), fs.readlinkSync(current));
          continue;
        }
      } catch (error) {
        if (!isMissingPathError(error)) break;
      }

      const parent = api.dirname(current);
      if (parent === current) break;
      rest.push(api.basename(current));
      current = parent;
    }

    realPathCache.set(target, resolved);
    return resolved;
  }

  function ensureRoots(): void {
    if (rootsInitialized) return;
    rootsInitialized = true;

    for (const configured of configuredDirectories) {
      const withWorkspace = configured.replaceAll(WORKSPACE_TOKEN, cwd);
      if (hasUnsupportedHomeSyntax(withWorkspace)) continue;
      const expanded = expandEnvVars(withWorkspace);
      if ("error" in expanded) continue;
      const absolute = api.resolve(cwd, expandHome(expanded.value, api));
      displayRoots.push(absolute);
      allowedKeys.add(normalizeKey(absolute, platform));

      const real = resolveRealPath(absolute);
      if (real) allowedKeys.add(normalizeKey(real, platform));
    }
  }

  function isAllowedKey(key: string): boolean {
    ensureRoots();
    for (const root of allowedKeys) {
      if (isWithin(key, root)) return true;
    }
    return false;
  }

  function deniedMessage(displayInput: string): string {
    ensureRoots();
    const rootList = displayRoots.length > 0 ? displayRoots.join(", ") : "(none)";
    return `file-access-guard: ${displayInput} is outside the allowed directories (${rootList}).`;
  }

  function checkAbsolute(absNative: string, displayInput: string): string | null {
    const realNative = resolveRealPath(absNative);
    if (!realNative) {
      return `file-access-guard: unable to verify ${displayInput}; access denied.`;
    }
    const lexicalKey = normalizeKey(absNative, platform);
    const realKey = normalizeKey(realNative, platform);
    if (!isAllowedKey(lexicalKey) || !isAllowedKey(realKey)) {
      return deniedMessage(displayInput);
    }
    return null;
  }

  function resolveToolPath(input: string, baseDir?: string): { absolute: string } | { error: string } {
    if (typeof input !== "string" || input.trim() === "") {
      return { error: "file-access-guard: empty or invalid path." };
    }
    if (input.includes("\0")) {
      return { error: "file-access-guard: invalid path contains a null byte." };
    }
    const trimmed = input.trim();
    if (hasUnsupportedHomeSyntax(trimmed)) {
      return { error: deniedMessage(trimmed) };
    }
    if (platform === "win32" && isWindowsDriveRelative(trimmed)) {
      return { error: `file-access-guard: drive-relative path ${trimmed} is not allowed; use an absolute path.` };
    }
    const base = baseDir ? api.resolve(cwd, baseDir) : cwd;
    return { absolute: api.resolve(base, expandHome(trimmed, api)) };
  }

  function checkPath(input: string, baseDir?: string): string | null {
    const resolved = resolveToolPath(input, baseDir);
    if ("error" in resolved) return resolved.error;
    return checkAbsolute(resolved.absolute, input.trim());
  }

  function toBashNativePath(word: string, currentCwd: string): string {
    let candidate = word;
    if (platform === "win32" && /^\/[A-Za-z](?:\/|$)/.test(candidate)) {
      const drive = candidate[1].toUpperCase();
      candidate = `${drive}:${candidate.length === 2 ? "/" : candidate.slice(2)}`;
    }
    return api.resolve(currentCwd, expandHome(candidate, api));
  }

  function isHarmlessDevice(word: string): boolean {
    return HARMLESS_DEVICE_PATHS.has(platform === "win32" ? word.toLowerCase() : word);
  }

  function validatePathWord(word: string, currentCwd: string): string | null {
    if (word === "" || word === "-" || word === "--" || isHarmlessDevice(word)) return null;
    if (hasUnsupportedHomeSyntax(word)) return deniedMessage(word);
    if (platform === "win32" && isWindowsDriveRelative(word)) {
      return `file-access-guard: drive-relative path ${word} is not allowed; use an absolute path.`;
    }

    if (isAssignment(word)) {
      const value = word.slice(word.indexOf("=") + 1);
      return value === "" ? null : validatePathWord(value, currentCwd);
    }

    if (word.startsWith("-")) {
      const eq = word.indexOf("=");
      if (eq > 0) return validatePathWord(word.slice(eq + 1), currentCwd);
      const attached = extractOptionAttachedPath(word);
      return attached ? validatePathWord(attached, currentCwd) : null;
    }

    return checkAbsolute(toBashNativePath(word, currentCwd), word);
  }

  function envValue(name: string): string | null {
    if (platform === "win32") {
      const key = Object.keys(process.env).find((candidate) => candidate.toLowerCase() === name.toLowerCase());
      const value = key ? process.env[key] : undefined;
      if (value) return value;
    } else {
      const value = process.env[name];
      if (value) return value;
    }
    const key = name.toUpperCase();
    if (key === "HOME" || key === "USERPROFILE") return os.homedir();
    if (key === "TMP" || key === "TEMP" || key === "TMPDIR") return os.tmpdir();
    return null;
  }

  function expandEnvVars(word: string): { value: string } | { error: string } {
    let error: string | null = null;
    const value = word.replace(ENV_REF, (match, braced, bare, percent) => {
      const name = (braced ?? bare ?? percent) as string;
      const resolved = envValue(name);
      if (resolved === null) {
        error ??= `file-access-guard: unable to resolve environment variable ${match} in shell commands.`;
        return match;
      }
      return resolved;
    });
    return error === null ? { value } : { error };
  }

  function validateWord(word: string, currentCwd: string): string | null {
    if (word === "") return null;
    if (/file:\/\//i.test(word)) return deniedMessage(word);

    const expanded = expandEnvVars(word);
    if ("error" in expanded) return expanded.error;

    const cleaned = expanded.value.replace(HARMLESS_URL, " ");
    const looksLikePath =
      /^[A-Za-z]:[\\/]/.test(cleaned) ||
      cleaned.startsWith("/") ||
      cleaned.startsWith("\\") ||
      cleaned.startsWith("~");
    if (/[;|&<>]/.test(cleaned) || (/\s/.test(cleaned) && !looksLikePath)) {
      const nested = checkBashScript(cleaned, currentCwd);
      if (nested) return nested;
    }

    return validatePathWord(cleaned, currentCwd);
  }

  function commandNameFor(words: string[]): { index: number; name: string } {
    let index = 0;
    while (index < words.length && isAssignment(words[index])) index += 1;
    while (index < words.length && (words[index] === "command" || words[index] === "builtin")) index += 1;
    const raw = index < words.length ? words[index] : "";
    const normalized = raw.replace(/\\/g, "/");
    const name = normalized.slice(normalized.lastIndexOf("/") + 1).toLowerCase();
    return { index, name };
  }

  function isCdOption(word: string): boolean {
    return word === "--" || word === "/d" || /^-[A-Za-z@]+$/.test(word);
  }

  function isCmdShellFlag(name: string, word: string): boolean {
    return (name === "cmd" || name === "cmd.exe") && /^\/[a-z]$/i.test(word);
  }

  function checkSegment(words: string[], currentCwd: string): { cwd: string } | { error: string } {
    if (words.length === 0) return { cwd: currentCwd };

    const { index: commandIndex, name: command } = commandNameFor(words);

    for (let i = 0; i < words.length; i += 1) {
      if ((command === "cd" || command === "pushd") && isCdOption(words[i])) continue;
      if (isCmdShellFlag(command, words[i])) continue;
      const error = validateWord(words[i], currentCwd);
      if (error) return { error };
    }

    if (command !== "cd" && command !== "pushd") return { cwd: currentCwd };

    let target: string | null = null;
    for (let i = commandIndex + 1; i < words.length; i += 1) {
      if (isCdOption(words[i])) continue;
      target = words[i];
      break;
    }

    if (target === "-") {
      return { error: "file-access-guard: changing to the previous directory is not allowed." };
    }
    let resolvedTarget = os.homedir();
    if (target !== null) {
      const expanded = expandEnvVars(target);
      if ("error" in expanded) return { error: expanded.error };
      resolvedTarget = toBashNativePath(expanded.value, currentCwd);
    }
    const targetError = checkAbsolute(resolvedTarget, target ?? "~");
    if (targetError) return { error: targetError };
    return { cwd: resolvedTarget };
  }

  function checkBashScript(command: string, startCwd: string): string | null {
    const parsed = parseShell(command);
    if (parsed.error) {
      return `file-access-guard: ${parsed.error}`;
    }

    let currentCwd = startCwd;
    let segment: string[] = [];

    const flush = (): string | null => {
      if (segment.length === 0) return null;
      const result = checkSegment(segment, currentCwd);
      segment = [];
      if ("error" in result) return result.error;
      currentCwd = result.cwd;
      return null;
    };

    for (const token of parsed.tokens) {
      if (token.kind === "sep") {
        const error = flush();
        if (error) return error;
      } else {
        segment.push(token.value);
      }
    }

    return flush();
  }

  return {
    checkPath,
    checkBash(command: string): string | null {
      return checkBashScript(command, cwd);
    },
  };
}

function extractPatchPaths(patch: string): string[] {
  const paths: string[] = [];
  for (const line of patch.split(/\r?\n/)) {
    const header = /^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$/.exec(line);
    const move = /^\*\*\* Move to:\s*(.+?)\s*$/.exec(line);
    const diff = /^(?:---|\+\+\+)\s+(?:a\/|b\/)?([^\t]+?)(?:\t.*)?$/.exec(line);
    const found = header?.[1] ?? move?.[1] ?? diff?.[1];
    if (found && found !== "/dev/null") paths.push(found);
  }
  return paths;
}

export function checkToolAccess(
  tool: string,
  input: unknown,
  policy: AccessPolicy,
): { block: string } | undefined {
  const deny = (message: string) => ({ block: message });
  if (!input || typeof input !== "object") {
    return deny(`file-access-guard: invalid input for ${tool}.`);
  }
  const args = input as Record<string, unknown>;

  if (tool === "read" || tool === "write" || tool === "edit") {
    if (typeof args.filePath !== "string") {
      return deny(`file-access-guard: ${tool} did not provide a filePath.`);
    }
    const error = policy.checkPath(args.filePath);
    return error ? deny(error) : undefined;
  }

  if (tool === "apply_patch") {
    const paths = new Set<string>();
    if (Array.isArray(args.filePaths)) {
      for (const item of args.filePaths) {
        if (typeof item !== "string") return deny("file-access-guard: invalid apply_patch filePaths entry.");
        paths.add(item);
      }
    }
    if (typeof args.patch === "string") {
      for (const item of extractPatchPaths(args.patch)) paths.add(item);
    }
    if (paths.size === 0) {
      return deny("file-access-guard: unable to determine which files apply_patch accesses.");
    }
    for (const filePath of paths) {
      const error = policy.checkPath(filePath);
      if (error) return deny(error);
    }
    return undefined;
  }

  if (tool === "bash") {
    if (typeof args.command !== "string") {
      return deny("file-access-guard: bash did not provide a command.");
    }
    const error = policy.checkBash(args.command);
    return error ? deny(error) : undefined;
  }

  if (tool === "pr.create") {
    if (args.path === undefined || args.path === null || args.path === "") return undefined;
    if (typeof args.path !== "string") {
      return deny("file-access-guard: pr.create path must be a string.");
    }
    const error = policy.checkPath(args.path);
    return error ? deny(error) : undefined;
  }

  return undefined;
}
