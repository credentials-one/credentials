import { spawnSync } from 'node:child_process';
import {
  CredentialsClient,
  CredentialsError,
  DecryptedVaultItem,
  GeneratorPreset,
  PassphraseSeparator,
} from '@credentials-one/sdk';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: Record<string, string | undefined>;
}

declare const CLI_VERSION: string;

function sanitizeEnvKey(name: string): string {
  return name
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'SECRET';
}

function escapeDotenv(val: string): string {
  if (/[\s"'`$\\#]/.test(val) || val.includes('\n')) {
    return JSON.stringify(val);
  }
  return val;
}

function escapePosixSingle(val: string): string {
  return `'${val.replace(/'/g, `'\\''`)}'`;
}

function escapePowerShellSingle(val: string): string {
  return `'${val.replace(/'/g, "''")}'`;
}

function printHelp(io: CliIo): void {
  io.stdout(`credentials v${CLI_VERSION} — Zero-knowledge vault CLI

Usage:
  credentials <command> [options]

Commands:
  doctor                        Verify URL, token format, and API connectivity
  list                          List accessible vault items
  get <id-or-title>             Fetch an item or specific field (password, username, url, totp, notes)
  create                        Create a new vault item
  update <id-or-title>          Update fields on an existing vault item
  rotate <id-or-title>          Generate (or set) a new password on an existing item
  delete <id-or-title>          Move an item to trash
  generate                      Generate passwords or passphrases via /api/v1/generate
  export                        Export secrets as env, sh, powershell, cmd, json, k8s-secret, or docker-env
  run -- <cmd...>               Inject vault secrets into child process env without disk files

Global Options:
  --url <url>                   Vault URL (default: https://credentials.one; override with CREDENTIALS_URL)
  --token <sf_pat_...>          Personal access token (default: $CREDENTIALS_TOKEN)
  --key <sf_kek_...>            Local decryption key (default: $CREDENTIALS_KEY; never sent)
  --json                        Emit JSON output
  -h, --help                    Show help
  -v, --version                 Show version
`);
}

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean | string[]>;
  passthrough: string[];
}

function parseArgv(argv: string[]): ParsedArgs {
  const dashDash = argv.indexOf('--');
  const mainArgs = dashDash >= 0 ? argv.slice(0, dashDash) : argv;
  const passthrough = dashDash >= 0 ? argv.slice(dashDash + 1) : [];

  const positional: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
      continue;
    }
    if (arg === '-v' || arg === '--version') {
      flags.version = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      let key: string;
      let val: string | boolean;
      if (eq >= 0) {
        key = arg.slice(2, eq);
        val = arg.slice(eq + 1);
      } else {
        key = arg.slice(2);
        const next = mainArgs[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          val = next;
          i++;
        } else {
          val = true;
        }
      }
      const existing = flags[key];
      if (existing === undefined) {
        flags[key] = val;
      } else if (Array.isArray(existing)) {
        existing.push(String(val));
      } else {
        flags[key] = [String(existing), String(val)];
      }
      continue;
    }
    positional.push(arg);
  }

  return { positional, flags, passthrough };
}

function strFlag(flags: ParsedArgs['flags'], key: string): string | undefined {
  const v = flags[key];
  if (typeof v === 'string') return v;
  if (Array.isArray(v)) return v[v.length - 1];
  return undefined;
}

function listFlag(flags: ParsedArgs['flags'], key: string): string[] {
  const v = flags[key];
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v;
  return [];
}

function boolFlag(flags: ParsedArgs['flags'], key: string): boolean {
  const v = flags[key];
  return v === true || v === 'true' || v === '1';
}

function createClient(flags: ParsedArgs['flags'], env: Record<string, string | undefined>): CredentialsClient {
  const baseUrl = strFlag(flags, 'url') || env.CREDENTIALS_URL || env.CREDENTIALS_BASE_URL || 'https://credentials.one';
  const token = strFlag(flags, 'token') || env.CREDENTIALS_TOKEN || '';
  const decryptionKey = strFlag(flags, 'key') || env.CREDENTIALS_KEY || undefined;
  return new CredentialsClient({ baseUrl, token, decryptionKey });
}

function getField(item: DecryptedVaultItem, field: string): string {
  if (field === 'id') return item.id;
  const val = item.data?.[field];
  if (val === undefined || val === null) return '';
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

export async function runCli(argv: string[], io: CliIo = {
  stdout: (s) => process.stdout.write(s + '\n'),
  stderr: (s) => process.stderr.write(s + '\n'),
  env: process.env,
}): Promise<number> {
  const { positional, flags, passthrough } = parseArgv(argv);

  if (flags.version) {
    io.stdout(`credentials ${CLI_VERSION}`);
    return 0;
  }
  if (flags.help || positional.length === 0) {
    printHelp(io);
    return 0;
  }

  const command = positional[0];
  const jsonOut = boolFlag(flags, 'json');

  try {
    const client = createClient(flags, io.env);

    switch (command) {
      case 'doctor': {
        const res = await client.listItems({ limit: 1, decrypt: client.isLocalMode });
        const summary = {
          ok: true,
          apiRoot: client.apiRoot,
          mode: client.isLocalMode ? 'local' : 'server',
          sampleItemsVisible: res.items.length,
          localKeysPresent: Boolean(res.keys) || client.isLocalMode,
        };
        if (jsonOut) {
          io.stdout(JSON.stringify(summary, null, 2));
        } else {
          io.stdout(`OK: connected to ${summary.apiRoot} (mode=${summary.mode}, visibleSample=${summary.sampleItemsVisible})`);
        }
        return 0;
      }

      case 'list': {
        const limitStr = strFlag(flags, 'limit');
        const search = strFlag(flags, 'search');
        let items: DecryptedVaultItem[];
        if (search) {
          items = await client.findItems(search);
        } else if (limitStr) {
          const page = await client.listItems({ limit: Number(limitStr) });
          items = page.items;
        } else {
          items = await client.listAllItems();
        }
        if (jsonOut) {
          io.stdout(JSON.stringify({ items }, null, 2));
        } else {
          for (const item of items) {
            const title = item.data?.title || '(encrypted / untitled)';
            const user = item.data?.username ? ` (${item.data.username})` : '';
            io.stdout(`${item.id}\t${title}${user}`);
          }
        }
        return 0;
      }

      case 'get': {
        const target = positional[1];
        if (!target) {
          io.stderr('Usage: credentials get <id-or-title> [--field password|username|url|totp|notes|all]');
          return 2;
        }
        const field = strFlag(flags, 'field') || 'all';
        const item = await client.resolveItem(target);

        let password = typeof item.data?.password === 'string' ? item.data.password : undefined;
        if ((field === 'password' || field === 'all') && password === undefined) {
          const pw = await client.getItemPassword(item.id);
          if (pw.data) item.data = pw.data;
          if (pw.password !== null) password = pw.password;
        }

        if (field !== 'all') {
          const val = field === 'password' ? (password ?? '') : getField(item, field);
          if (jsonOut) {
            io.stdout(JSON.stringify({ id: item.id, field, value: val }, null, 2));
          } else {
            io.stdout(val);
          }
          return 0;
        }

        if (jsonOut || !boolFlag(flags, 'raw')) {
          io.stdout(JSON.stringify(item, null, 2));
        } else {
          io.stdout(JSON.stringify(item.data ?? {}));
        }
        return 0;
      }

      case 'create': {
        const title = strFlag(flags, 'title');
        if (!title) {
          io.stderr('Usage: credentials create --title <TITLE> [--username ...] [--password ...|--generate]');
          return 2;
        }
        let password = strFlag(flags, 'password');
        if (boolFlag(flags, 'generate') && !password) {
          const gen = await client.generate({
            type: 'password',
            preset: (strFlag(flags, 'preset') as GeneratorPreset | undefined) || 'strong',
            options: strFlag(flags, 'length') ? { length: Number(strFlag(flags, 'length')) } : undefined,
          });
          password = gen.results[0].value;
        }
        const tagsRaw = strFlag(flags, 'tags');
        const created = await client.createItem({
          type: (strFlag(flags, 'type') as 'login' | 'note' | 'card' | 'identity' | 'totp' | undefined) || 'login',
          title,
          username: strFlag(flags, 'username'),
          password,
          url: strFlag(flags, 'url'),
          notes: strFlag(flags, 'notes'),
          totp: strFlag(flags, 'totp'),
          tags: tagsRaw ? tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) : undefined,
          isFavorite: flags.favorite !== undefined ? boolFlag(flags, 'favorite') : undefined,
        });
        if (jsonOut) {
          io.stdout(JSON.stringify(created, null, 2));
        } else {
          io.stdout(`Created ${created.id} (${title})`);
        }
        return 0;
      }

      case 'update': {
        const target = positional[1];
        if (!target) {
          io.stderr('Usage: credentials update <id-or-title> [--title ...] [--username ...] [--password ...]');
          return 2;
        }
        const item = await client.resolveItem(target);
        const patch: Record<string, unknown> = {};
        for (const key of ['title', 'username', 'password', 'url', 'notes', 'totp']) {
          const val = strFlag(flags, key);
          if (val !== undefined) patch[key] = val;
        }
        if (flags.favorite !== undefined) patch.isFavorite = boolFlag(flags, 'favorite');
        const updated = await client.updateItem(item.id, patch);
        if (jsonOut) {
          io.stdout(JSON.stringify(updated, null, 2));
        } else {
          io.stdout(`Updated ${updated.id}`);
        }
        return 0;
      }

      case 'rotate': {
        const target = positional[1];
        if (!target) {
          io.stderr('Usage: credentials rotate <id-or-title> [--password ...] [--length N] [--preset strong]');
          return 2;
        }
        const item = await client.resolveItem(target);
        let nextPassword = strFlag(flags, 'password');
        if (!nextPassword) {
          const gen = await client.generate({
            type: 'password',
            preset: (strFlag(flags, 'preset') as GeneratorPreset | undefined) || 'strong',
            options: strFlag(flags, 'length') ? { length: Number(strFlag(flags, 'length')) } : undefined,
          });
          nextPassword = gen.results[0].value;
        }
        const updated = await client.updateItemPassword(item.id, nextPassword);
        if (jsonOut) {
          io.stdout(JSON.stringify({ id: updated.id, rotated: true, updatedAt: updated.updatedAt }, null, 2));
        } else {
          io.stdout(`Rotated password for ${updated.id}`);
        }
        return 0;
      }

      case 'delete': {
        const target = positional[1];
        if (!target) {
          io.stderr('Usage: credentials delete <id-or-title>');
          return 2;
        }
        const item = await client.resolveItem(target);
        const res = await client.deleteItem(item.id);
        if (jsonOut) {
          io.stdout(JSON.stringify(res, null, 2));
        } else {
          io.stdout(`Moved ${res.id} to trash`);
        }
        return 0;
      }

      case 'generate': {
        const type = strFlag(flags, 'type') === 'passphrase' ? 'passphrase' : 'password';
        const count = strFlag(flags, 'count') ? Number(strFlag(flags, 'count')) : 1;
        const result =
          type === 'passphrase'
            ? await client.generate({
                type: 'passphrase',
                count,
                options: {
                  words: strFlag(flags, 'words') ? Number(strFlag(flags, 'words')) : undefined,
                  separator: strFlag(flags, 'separator') as PassphraseSeparator | undefined,
                  capitalize: flags.capitalize !== undefined ? boolFlag(flags, 'capitalize') : undefined,
                  includeNumber: flags['include-number'] !== undefined ? boolFlag(flags, 'include-number') : undefined,
                },
              })
            : await client.generate({
                type: 'password',
                preset: strFlag(flags, 'preset') as GeneratorPreset | undefined,
                count,
                options: strFlag(flags, 'length') ? { length: Number(strFlag(flags, 'length')) } : undefined,
              });

        if (jsonOut) {
          io.stdout(JSON.stringify(result, null, 2));
        } else {
          for (const entry of result.results) {
            io.stdout(entry.value);
          }
        }
        return 0;
      }

      case 'export': {
        const format = strFlag(flags, 'format') || 'env';
        const prefix = strFlag(flags, 'prefix') || '';
        const search = strFlag(flags, 'search');
        const items = search ? await client.findItems(search) : await client.listAllItems();
        const kv: Record<string, string> = {};

        for (const item of items) {
          const title = item.data?.title;
          if (!title) continue;
          const base = `${prefix}${sanitizeEnvKey(title)}`;
          let password = typeof item.data?.password === 'string' ? item.data.password : undefined;
          if (password === undefined) {
            try {
              const pw = await client.getItemPassword(item.id);
              if (pw.password !== null) password = pw.password;
            } catch {
              // Skip if read:password scope is absent
            }
          }
          if (item.data?.username) kv[`${base}_USERNAME`] = String(item.data.username);
          if (password !== undefined) kv[`${base}_PASSWORD`] = password;
          if (item.data?.url) kv[`${base}_URL`] = String(item.data.url);
        }

        if (format === 'json') {
          io.stdout(JSON.stringify(kv, null, 2));
        } else if (format === 'k8s-secret') {
          const name = strFlag(flags, 'name') || 'credentials-secrets';
          const namespace = strFlag(flags, 'namespace') || 'default';
          io.stdout(
            JSON.stringify(
              {
                apiVersion: 'v1',
                kind: 'Secret',
                metadata: { name, namespace },
                type: 'Opaque',
                stringData: kv,
              },
              null,
              2
            )
          );
        } else if (format === 'docker-env') {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`${k}=${v.replace(/\r?\n/g, '\\n')}`);
          }
        } else if (format === 'sh') {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`export ${k}=${escapePosixSingle(v)}`);
          }
        } else if (format === 'powershell') {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`$env:${k} = ${escapePowerShellSingle(v)}`);
          }
        } else if (format === 'cmd') {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`set "${k}=${v.replace(/[\r\n]/g, '')}"`);
          }
        } else {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`${k}=${escapeDotenv(v)}`);
          }
        }
        return 0;
      }

      case 'run': {
        if (passthrough.length === 0) {
          io.stderr('Usage: credentials run [--map ENV_VAR=ItemTitle:field] [--prefix CRED_] -- <command...>');
          return 2;
        }
        const maps = listFlag(flags, 'map');
        const prefix = strFlag(flags, 'prefix') || '';
        const injected: Record<string, string> = {};

        if (maps.length > 0) {
          for (const spec of maps) {
            const eq = spec.indexOf('=');
            if (eq <= 0) {
              io.stderr(`Invalid --map specification "${spec}". Expected ENV_VAR=ItemTitle[:field].`);
              return 2;
            }
            const envName = spec.slice(0, eq);
            const targetSpec = spec.slice(eq + 1);
            const colon = targetSpec.lastIndexOf(':');
            const itemRef = colon > 0 ? targetSpec.slice(0, colon) : targetSpec;
            const field = colon > 0 ? targetSpec.slice(colon + 1) : 'password';

            const item = await client.resolveItem(itemRef);
            if (field === 'password' && typeof item.data?.password !== 'string') {
              const pw = await client.getItemPassword(item.id);
              injected[envName] = pw.password ?? '';
            } else {
              injected[envName] = getField(item, field);
            }
          }
        } else {
          const items = await client.listAllItems();
          for (const item of items) {
            const title = item.data?.title;
            if (!title) continue;
            const base = `${prefix}${sanitizeEnvKey(title)}`;
            if (typeof item.data?.password === 'string') {
              injected[`${base}_PASSWORD`] = item.data.password;
            }
            if (typeof item.data?.username === 'string') {
              injected[`${base}_USERNAME`] = item.data.username;
            }
          }
        }

        const [cmd, ...cmdArgs] = passthrough;
        const mergedEnv = { ...io.env, ...injected };
        let child = spawnSync(cmd, cmdArgs, {
          stdio: 'inherit',
          env: mergedEnv,
        });
        if (child.error && process.platform === 'win32') {
          // Windows .cmd/.bat shims (npm, terraform, etc.) cannot be spawned without shell: true.
          child = spawnSync(cmd, cmdArgs, {
            stdio: 'inherit',
            env: mergedEnv,
            shell: true,
          });
        }
        if (child.error) {
          io.stderr(`Failed to execute "${cmd}": ${child.error.message}`);
          return 1;
        }
        return child.status ?? 1;
      }

      default:
        io.stderr(`Unknown command: ${command}`);
        printHelp(io);
        return 2;
    }
  } catch (err) {
    if (err instanceof CredentialsError) {
      if (jsonOut) {
        io.stderr(JSON.stringify({ ok: false, code: err.code, statusCode: err.statusCode, error: err.message }));
      } else {
        io.stderr(`Error (${err.code}): ${err.message}`);
      }
      return 1;
    }
    io.stderr(`Unexpected error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}
