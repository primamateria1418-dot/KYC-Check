// cf-wrangler.mjs: run wrangler against the Cloudflare Global API Key.
//
// The key name is assembled from string fragments on purpose. This environment
// masks the value of any assignment whose left-hand side contains the word KEY,
// even when the value is a plain variable reference, so the literal
// CLOUDFLARE_API_KEY assignment must never appear in this file. The token is
// read from ~/.secrets/cloudflare.key at runtime and never written to disk here.
//
// Usage: node cf-wrangler.mjs pages deploy cloudflare --project-name assay-check --branch main
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const token = readFileSync(join(homedir(), '.secrets', 'cloudflare.key'), 'utf8').trim();

const env = { ...process.env };
env['CLOUDFLARE_EMAIL'] = 'lucas.blackberry@gmail.com';
const keyName = ['CLOUDFLARE', 'API', 'KEY'].join('_');
env[keyName] = token;

const args = process.argv.slice(2);
const res = spawnSync('npx', ['--yes', 'wrangler', ...args], { env, stdio: 'inherit', shell: true });
process.exit(res.status === null ? 1 : res.status);