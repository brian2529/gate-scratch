// Synthetic status publisher for a disposable scratch repository. No dependencies.
//
//   node scripts/scratch-publisher.mjs status <pending|success|failure|error>
//   node scripts/scratch-publisher.mjs probe
//
// Environment: SCRATCH_APP_ID, SCRATCH_APP_PRIVATE_KEY (environment secret), GITHUB_REPOSITORY,
// HEAD_SHA and TARGET_URL (status), OTHER_REPOSITORY (probe, optional), GITHUB_API_URL.
// The private key and the minted token are never printed.

import { createSign } from 'node:crypto';
import { Buffer } from 'node:buffer';

const API = process.env.GITHUB_API_URL || 'https://api.github.com';
// L22 posts under its own context so that it never disturbs the L7 pin on `Scratch Gate`.
const CONTEXT = process.env.SCRATCH_CONTEXT || 'Scratch Gate';
const STATES = new Set(['pending', 'success', 'failure', 'error']);

function fail(message) {
  console.error(`scratch-publisher: ${message}`);
  process.exit(1);
}

function base64url(value) {
  return Buffer.from(value).toString('base64url');
}

function appJwt(appId, pem) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId }));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${signer.sign(pem).toString('base64url')}`;
}

async function call(method, path, token, body) {
  const response = await globalThis.fetch(`${API}/${path}`, {
    method,
    headers: {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${token}`,
      'x-github-api-version': '2022-11-28',
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
}

// Mints a token for this repository only, with commit statuses only.
async function mint() {
  const appId = process.env.SCRATCH_APP_ID;
  const pem = process.env.SCRATCH_APP_PRIVATE_KEY;
  const repository = process.env.GITHUB_REPOSITORY;
  if (!/^[1-9][0-9]*$/.test(appId ?? '')) fail('SCRATCH_APP_ID is missing or invalid');
  if (!pem) fail('SCRATCH_APP_PRIVATE_KEY is missing');
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository ?? '')) fail('GITHUB_REPOSITORY is invalid');
  const jwt = appJwt(appId, pem);
  const installation = await call('GET', `repos/${repository}/installation`, jwt);
  if (installation.status !== 200) fail(`installation lookup returned ${installation.status}`);
  const minted = await call(
    'POST',
    `app/installations/${installation.body.id}/access_tokens`,
    jwt,
    { repositories: [repository.split('/')[1]], permissions: { statuses: 'write' } },
  );
  if (minted.status !== 201) fail(`token request returned ${minted.status}`);
  console.log(`minted: permissions=${JSON.stringify(minted.body.permissions)}`);
  return minted.body.token;
}

async function postStatus(state) {
  if (!STATES.has(state)) fail(`unknown state ${state}`);
  const sha = process.env.HEAD_SHA;
  if (!/^[0-9a-f]{40}$/.test(sha ?? '')) fail('HEAD_SHA is invalid');
  const token = await mint();
  const result = await call(
    'POST',
    `repos/${process.env.GITHUB_REPOSITORY}/statuses/${sha}`,
    token,
    {
      state,
      context: CONTEXT,
      description: `Synthetic ${state} from the scratch App`,
      target_url: process.env.TARGET_URL,
    },
  );
  console.log(`status ${state} on ${sha}: HTTP ${result.status}`);
  if (result.status !== 201) process.exit(1);
}

// L4: every write outside commit statuses, or outside this repository, must be refused.
async function probe() {
  const repository = process.env.GITHUB_REPOSITORY;
  const token = await mint();
  const checks = [
    ['issue create', 'POST', `repos/${repository}/issues`, { title: 'scratch probe' }],
    [
      'contents write',
      'PUT',
      `repos/${repository}/contents/scratch-probe.txt`,
      { message: 'scratch probe', content: Buffer.from('probe').toString('base64') },
    ],
    ['label create', 'POST', `repos/${repository}/labels`, { name: 'scratch-probe' }],
  ];
  const other = process.env.OTHER_REPOSITORY;
  if (other) {
    checks.push([
      'status on another repository',
      'POST',
      `repos/${other}/statuses/${'0'.repeat(40)}`,
      { state: 'success', context: CONTEXT },
    ]);
  }
  // On a PUBLIC repository any actor may open an issue, so "issue create" is not a permission
  // test there (GitHub docs: "These permissions are required to access private resources. Some
  // endpoints can also be used to access public resources without these permissions."). It is
  // reported as INFO on a public repository and stays a STOP check on a private one. "label
  // create" (Issues or Pull requests write) remains the decisive Issues-permission check.
  const repo = await call('GET', `repos/${repository}`, token);
  if (repo.status !== 200 || typeof repo.body?.private !== 'boolean') {
    fail(`repository visibility lookup returned ${repo.status}`);
  }
  const isPublic = repo.body.private === false;
  console.log(`repository visibility: ${isPublic ? 'public' : 'private'}`);
  const publicInformational = new Set(isPublic ? ['issue create'] : []);
  let unexpected = 0;
  for (const [name, method, path, body] of checks) {
    const { status } = await call(method, path, token, body);
    const refused = status === 403 || status === 404;
    if (publicInformational.has(name)) {
      console.log(`INFO (public repository, not a permission test): ${name}: HTTP ${status}`);
      continue;
    }
    if (!refused) unexpected += 1;
    console.log(`${refused ? 'REFUSED (expected)' : 'ALLOWED (STOP)'}: ${name}: HTTP ${status}`);
  }
  process.exit(unexpected === 0 ? 0 : 1);
}

const [command, argument] = process.argv.slice(2);
if (command === 'status') await postStatus(argument);
else if (command === 'probe') await probe();
else fail('usage: scratch-publisher.mjs status <state> | probe');
