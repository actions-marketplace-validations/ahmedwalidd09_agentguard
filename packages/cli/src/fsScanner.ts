import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import {
  PolicyConfigSchema,
  normalizeFilePath,
  type PolicyConfig,
  type VirtualFile,
} from '@agentguard/core';

const ALWAYS_SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn']);

const BINARY_EXTENSIONS = new Set([
  '.7z',
  '.avi',
  '.bin',
  '.bmp',
  '.bz2',
  '.class',
  '.db',
  '.dll',
  '.dmg',
  '.doc',
  '.docx',
  '.dylib',
  '.eot',
  '.exe',
  '.flac',
  '.gif',
  '.gz',
  '.ico',
  '.jar',
  '.jpeg',
  '.jpg',
  '.lockb',
  '.mkv',
  '.mov',
  '.mp3',
  '.mp4',
  '.o',
  '.obj',
  '.otf',
  '.pdf',
  '.png',
  '.pyc',
  '.pyo',
  '.rar',
  '.so',
  '.sqlite',
  '.tar',
  '.tif',
  '.tiff',
  '.ttf',
  '.wasm',
  '.wav',
  '.webm',
  '.webp',
  '.woff',
  '.woff2',
  '.xls',
  '.xlsx',
  '.xz',
  '.zip',
]);

const DEFAULT_MAX_FILE_BYTES = 1024 * 1024; // 1 MiB

interface IgnoreRule {
  readonly baseDir: string;
  readonly negated: boolean;
  readonly dirOnly: boolean;
  readonly matchBasename: boolean;
  readonly regex: RegExp;
}

export interface CollectFilesOptions {
  readonly maxFileBytes?: number;
  readonly respectGitignore?: boolean;
  readonly respectAgentguardIgnore?: boolean;
}

export interface CollectFilesResult {
  readonly rootDir: string;
  readonly files: VirtualFile[];
  readonly skippedCount: number;
}

function globPatternToRegex(pattern: string): RegExp {
  let out = '^';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i] ?? '';
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

function parseIgnoreFile(content: string, baseDir: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    // Trim trailing unescaped spaces
    let line = rawLine.replace(/(?<!\\)\s+$/, '');
    if (!line) continue;
    if (line.startsWith('#')) continue;

    let negated = false;
    if (line.startsWith('!')) {
      negated = true;
      line = line.slice(1);
    } else if (line.startsWith('\\#') || line.startsWith('\\!')) {
      line = line.slice(1);
    }

    if (!line) continue;

    let dirOnly = false;
    if (line.endsWith('/')) {
      dirOnly = true;
      line = line.slice(0, -1);
    }
    if (!line) continue;

    const anchored = line.startsWith('/');
    if (anchored) {
      line = line.slice(1);
    }

    const normalized = line.replace(/\\/g, '/');
    if (!normalized) continue;

    const matchBasename = !anchored && !normalized.includes('/');
    rules.push({
      baseDir,
      negated,
      dirOnly,
      matchBasename,
      regex: globPatternToRegex(normalized),
    });
  }

  return rules;
}

function matchesIgnoreRules(
  relPosixPath: string,
  isDir: boolean,
  rules: readonly IgnoreRule[],
): boolean {
  let ignored = false;

  for (const rule of rules) {
    if (rule.dirOnly && !isDir) {
      // A directory-only rule also ignores everything inside that directory
      const relToBase = rule.baseDir
        ? relPosixPath.startsWith(`${rule.baseDir}/`)
          ? relPosixPath.slice(rule.baseDir.length + 1)
          : null
        : relPosixPath;
      if (relToBase === null) continue;

      const segments = relToBase.split('/');
      let matchedAncestor = false;
      if (rule.matchBasename) {
        // Any parent directory segment matching basename
        for (let i = 0; i < segments.length - 1; i++) {
          if (rule.regex.test(segments[i] ?? '')) {
            matchedAncestor = true;
            break;
          }
        }
      } else {
        for (let i = 1; i < segments.length; i++) {
          const prefix = segments.slice(0, i).join('/');
          if (rule.regex.test(prefix)) {
            matchedAncestor = true;
            break;
          }
        }
      }
      if (matchedAncestor) {
        ignored = !rule.negated;
      }
      continue;
    }

    const relToBase = rule.baseDir
      ? relPosixPath.startsWith(`${rule.baseDir}/`)
        ? relPosixPath.slice(rule.baseDir.length + 1)
        : null
      : relPosixPath;
    if (relToBase === null) continue;

    if (rule.matchBasename) {
      const idx = relToBase.lastIndexOf('/');
      const base = idx >= 0 ? relToBase.slice(idx + 1) : relToBase;
      if (rule.regex.test(base)) {
        ignored = !rule.negated;
      }
    } else if (rule.regex.test(relToBase)) {
      ignored = !rule.negated;
    }
  }

  return ignored;
}

function isBinaryBuffer(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function readIgnoreRulesInDir(
  absDir: string,
  relDir: string,
  respectGitignore: boolean,
  respectAgentguardIgnore: boolean,
): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  if (respectGitignore) {
    const gitignorePath = join(absDir, '.gitignore');
    if (existsSync(gitignorePath)) {
      try {
        rules.push(...parseIgnoreFile(readFileSync(gitignorePath, 'utf8'), relDir));
      } catch {
        // Ignore unreadable .gitignore
      }
    }
  }
  if (respectAgentguardIgnore) {
    const agIgnorePath = join(absDir, '.agentguardignore');
    if (existsSync(agIgnorePath)) {
      try {
        rules.push(...parseIgnoreFile(readFileSync(agIgnorePath, 'utf8'), relDir));
      } catch {
        // Ignore unreadable .agentguardignore
      }
    }
  }
  return rules;
}

/**
 * Walks a repository directory quickly and deterministically, honoring `.gitignore` and
 * `.agentguardignore` while skipping `node_modules`, `.git`, oversized files, and binaries.
 */
export function collectRepositoryFiles(
  targetDir: string,
  options: CollectFilesOptions = {},
): CollectFilesResult {
  const rootDir = resolve(targetDir);
  if (!existsSync(rootDir)) {
    throw new Error(`Target path does not exist: ${rootDir}`);
  }

  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const respectGitignore = options.respectGitignore ?? true;
  const respectAgentguardIgnore = options.respectAgentguardIgnore ?? true;

  const rootStat = statSync(rootDir);
  if (rootStat.isFile()) {
    const buf = readFileSync(rootDir);
    if (buf.length > maxFileBytes || isBinaryBuffer(buf)) {
      return { rootDir, files: [], skippedCount: 1 };
    }
    const baseName = rootDir.replace(/\\/g, '/').split('/').pop() ?? 'file';
    return {
      rootDir,
      files: [{ path: normalizeFilePath(baseName), content: buf.toString('utf8') }],
      skippedCount: 0,
    };
  }

  const files: VirtualFile[] = [];
  let skippedCount = 0;

  function walk(absDir: string, relDir: string, parentRules: readonly IgnoreRule[]): void {
    const localRules = readIgnoreRulesInDir(
      absDir,
      relDir,
      respectGitignore,
      respectAgentguardIgnore,
    );
    const activeRules = localRules.length > 0 ? [...parentRules, ...localRules] : parentRules;
    const hasNegations = activeRules.some((r) => r.negated);

    const entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );

    for (const entry of entries) {
      const name = entry.name;
      if (entry.isSymbolicLink()) {
        skippedCount += 1;
        continue;
      }

      if (entry.isDirectory()) {
        if (ALWAYS_SKIP_DIRS.has(name)) continue;
        const relPath = relDir ? `${relDir}/${name}` : name;
        // Prune ignored directory immediately unless negation rules might re-include nested paths
        if (!hasNegations && matchesIgnoreRules(relPath, true, activeRules)) {
          skippedCount += 1;
          continue;
        }
        walk(join(absDir, name), relPath, activeRules);
        continue;
      }

      if (!entry.isFile()) continue;

      const relPath = relDir ? `${relDir}/${name}` : name;
      if (matchesIgnoreRules(relPath, false, activeRules)) {
        skippedCount += 1;
        continue;
      }

      const ext = extname(name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) {
        skippedCount += 1;
        continue;
      }

      const absFile = join(absDir, name);
      let fileSize = 0;
      try {
        fileSize = statSync(absFile).size;
      } catch {
        skippedCount += 1;
        continue;
      }

      if (fileSize > maxFileBytes) {
        skippedCount += 1;
        continue;
      }

      let buf: Buffer;
      try {
        buf = readFileSync(absFile);
      } catch {
        skippedCount += 1;
        continue;
      }

      if (isBinaryBuffer(buf)) {
        skippedCount += 1;
        continue;
      }

      files.push({
        path: normalizeFilePath(relPath),
        content: buf.toString('utf8'),
      });
    }
  }

  walk(rootDir, '', []);

  return {
    rootDir,
    files,
    skippedCount,
  };
}

/**
 * Loads `.agentguard.json` (or an explicit `--config` path) and validates it against PolicyConfigSchema.
 */
export function loadPolicyConfig(
  rootDir: string,
  explicitConfigPath?: string,
): { policy: Partial<PolicyConfig>; configPath?: string } {
  const candidate = explicitConfigPath
    ? resolve(rootDir, explicitConfigPath)
    : resolve(rootDir, '.agentguard.json');

  if (!existsSync(candidate)) {
    if (explicitConfigPath) {
      throw new Error(`Config file not found: ${candidate}`);
    }
    return { policy: {} };
  }

  const rawText = readFileSync(candidate, 'utf8');
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON in config file ${candidate}: ${msg}`);
  }

  const validated = PolicyConfigSchema.partial().safeParse(parsedJson);
  if (!validated.success) {
    throw new Error(
      `Invalid AgentGuard config in ${candidate}: ${validated.error.issues
        .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
        .join('; ')}`,
    );
  }

  return {
    policy: validated.data,
    configPath: candidate,
  };
}
