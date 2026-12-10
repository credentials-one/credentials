const { version } = require('../package.json');
const esbuild = require('esbuild');

const shared = {
  bundle: true,
  platform: 'node',
  target: 'node18',
  format: 'cjs',
  define: { CLI_VERSION: JSON.stringify(version) },
};

esbuild.buildSync({
  ...shared,
  entryPoints: ['src/bin.ts'],
  outfile: 'dist/credentials.cjs',
});

esbuild.buildSync({
  ...shared,
  entryPoints: ['src/cli.ts'],
  outfile: 'dist/cli.js',
});
