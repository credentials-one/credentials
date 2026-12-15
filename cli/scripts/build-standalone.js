const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const { version } = require('../package.json');

const CLI_ROOT = path.resolve(__dirname, '..');
const OUT_DIR = path.join(CLI_ROOT, 'release');

const ALL_TARGETS = [
  { name: 'windows-x64', bunTarget: 'bun-windows-x64', filename: 'credentials-windows-x64.exe' },
  { name: 'linux-x64', bunTarget: 'bun-linux-x64', filename: 'credentials-linux-x64' },
  { name: 'linux-arm64', bunTarget: 'bun-linux-arm64', filename: 'credentials-linux-arm64' },
  { name: 'darwin-x64', bunTarget: 'bun-darwin-x64', filename: 'credentials-darwin-x64' },
  { name: 'darwin-arm64', bunTarget: 'bun-darwin-arm64', filename: 'credentials-darwin-arm64' },
];

function detectCurrentTarget() {
  const platform = process.platform === 'win32' ? 'windows' : process.platform;
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const name = `${platform}-${arch}`;
  const found = ALL_TARGETS.find((t) => t.name === name);
  if (!found) {
    throw new Error(`Unsupported host platform/arch for standalone build: ${name}`);
  }
  return found;
}

function parseTargets(argv) {
  if (argv.includes('--current')) {
    return [detectCurrentTarget()];
  }
  const idx = argv.indexOf('--target');
  if (idx >= 0) {
    const requested = argv[idx + 1];
    const found = ALL_TARGETS.find((t) => t.name === requested || t.bunTarget === requested);
    if (!found) {
      throw new Error(
        `Unknown target "${requested}". Valid targets: ${ALL_TARGETS.map((t) => t.name).join(', ')}`
      );
    }
    return [found];
  }
  return ALL_TARGETS;
}

function resolveBunCommand() {
  const candidates = process.platform === 'win32' ? ['bun.exe', 'bun'] : ['bun'];
  for (const cmd of candidates) {
    try {
      execFileSync(cmd, ['--version'], { stdio: 'ignore' });
      return cmd;
    } catch {
      // Try next candidate
    }
  }
  throw new Error(
    'Bun is required to compile standalone Node-free binaries. Install Bun from https://bun.sh and re-run.'
  );
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function main() {
  const targets = parseTargets(process.argv.slice(2));
  const bunCmd = resolveBunCommand();

  fs.mkdirSync(OUT_DIR, { recursive: true });

  const builtFiles = [];
  for (const target of targets) {
    const outPath = path.join(OUT_DIR, target.filename);
    console.log(`Building standalone binary: ${target.filename} (${target.bunTarget})...`);
    execFileSync(
      bunCmd,
      [
        'build',
        path.join(CLI_ROOT, 'src', 'bin.ts'),
        '--compile',
        '--minify',
        `--target=${target.bunTarget}`,
        '--define',
        `CLI_VERSION=${JSON.stringify(version)}`,
        '--outfile',
        outPath,
      ],
      {
        cwd: CLI_ROOT,
        stdio: 'inherit',
      }
    );
    builtFiles.push(target.filename);
  }

  // Write SHA256SUMS.txt for all binaries currently present in OUT_DIR
  const allPresent = ALL_TARGETS.map((t) => t.filename).filter((f) =>
    fs.existsSync(path.join(OUT_DIR, f))
  );
  const checksumLines = allPresent.map((filename) => {
    const digest = sha256File(path.join(OUT_DIR, filename));
    return `${digest}  ${filename}`;
  });
  fs.writeFileSync(path.join(OUT_DIR, 'SHA256SUMS.txt'), checksumLines.join('\n') + '\n', 'utf8');

  console.log(`\nBuilt ${builtFiles.length} standalone binary(ies) in ${OUT_DIR}:`);
  for (const line of checksumLines) {
    console.log(`  ${line}`);
  }
}

main();
