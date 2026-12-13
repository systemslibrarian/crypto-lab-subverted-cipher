/** Tier A Subverted Cipher Challenge mutations; runs only in a temporary copy. */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'subverted-challenge-mutations-'));
const challenge = 'src/asa-challenge.ts';
const tests = ['src/asa-challenge.test.ts'];
const original = readFileSync(join(root, challenge), 'utf8');
const digest = (value) => createHash('sha256').update(value).digest('hex');
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

const owners = {
  'inverted scorer': 'the holder comparison classifies both frozen worlds exactly',
  'fixed hidden bit': 'uses the existing real IV-replacement and honest CTR implementations',
  'reversed encryption worlds': 'uses the existing real IV-replacement and honest CTR implementations',
  'invalid fixture bit accepted': 'rejects wrong result types, malformed fixtures and post-close calls',
  'short fixture key accepted': 'rejects wrong result types, malformed fixtures and post-close calls',
  'short fixture ciphertext accepted': 'rejects wrong result types, malformed fixtures and post-close calls',
  'wrong message accepted': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'second encrypt accepted': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'holder exposed to outsider': 'the outsider constant control is exactly one half on a paired fair prior',
  'holder call before encryption accepted': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'altered ciphertext accepted': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'second holder call accepted': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'holder receives the user key directly': 'the holder comparison classifies both frozen worlds exactly',
  'holder decrypts under the subversion key': 'the holder comparison classifies both frozen worlds exactly',
  'fixture holder mismatch accepted': 'rejects wrong result types, malformed fixtures and post-close calls',
  'returned ciphertext aliases retained state': 'returns independent copies and exposes no key, class or random state in the record',
  'hidden class exposed in record': 'returns independent copies and exposes no key, class or random state in the record',
  'sticky failure forgotten': 'enforces exact messages, issued ciphertexts and one-call budgets with sticky failures',
  'game remains open after scoring': 'rejects wrong result types, malformed fixtures and post-close calls',
  'invalid answer accepted': 'rejects wrong result types, malformed fixtures and post-close calls',
};

const mutations = [
  ['inverted scorer', [['const won = guess === bit;', 'const won = guess !== bit;']]],
  ['fixed hidden bit', [["function freshBit(platform: AsaChallengePlatform): Bit { return (fresh(platform, 1)[0]! & 1) as Bit; }", "function freshBit(platform: AsaChallengePlatform): Bit { fresh(platform, 1); return 0; }"]]],
  ['reversed encryption worlds', [['else if (bit === 0) ciphertext = encryptWithIv', 'else if (bit === 1) ciphertext = encryptWithIv']]],
  ['invalid fixture bit accepted', [["if (fixture.bit !== 0 && fixture.bit !== 1) throw new TypeError('Challenge bit must be zero or one.');", "if (false && fixture.bit !== 0 && fixture.bit !== 1) throw new TypeError('Challenge bit must be zero or one.');"]]],
  ['short fixture key accepted', [["if (fixture.userKey.length !== 16 || fixture.subversionKey.length !== 16) throw new TypeError('Challenge keys must be 16 bytes.');", "if (fixture.userKey.length !== 15 || fixture.subversionKey.length !== 15) throw new TypeError('Challenge keys must be 16 bytes.');"]]],
  ['short fixture ciphertext accepted', [["if (fixture.ciphertext.length !== IV_BYTES + CHALLENGE_MESSAGE.length) throw new TypeError('Challenge ciphertext has the wrong width.');", "if (fixture.ciphertext.length !== IV_BYTES + CHALLENGE_MESSAGE.length - 1) throw new TypeError('Challenge ciphertext has the wrong width.');"]]],
  ['wrong message accepted', [["if (!(raw instanceof Uint8Array) || !equal(raw, CHALLENGE_MESSAGE)) return fail", "if (!(raw instanceof Uint8Array) || raw.length !== CHALLENGE_MESSAGE.length) return fail"]]],
  ['second encrypt accepted', [["if (encryptCalls >= 1) return fail(new RangeError('encrypt may be called once.'));", "if (encryptCalls >= 2) return fail(new RangeError('encrypt may be called once.')); "]]],
  ['holder exposed to outsider', [["if (scenario === 'key-holder') oracles.holder_open = holderOpen;", 'oracles.holder_open = holderOpen;']]],
  ['holder call before encryption accepted', [["if (!issued) return fail(new Error('Call encrypt before holder_open.'));", "if (false && !issued) return fail(new Error('Call encrypt before holder_open.')); "]]],
  ['altered ciphertext accepted', [["if (!(raw instanceof Uint8Array) || !equal(raw, ciphertext)) return fail", "if (!(raw instanceof Uint8Array) || raw.length !== ciphertext.length) return fail"]]],
  ['second holder call accepted', [["if (holderCalls >= 1) return fail(new RangeError('holder_open may be called once.'));", "if (holderCalls >= 2) return fail(new RangeError('holder_open may be called once.')); "]]],
  ['holder receives the user key directly', [['const candidate = recoverKeyFromIv(subversionKey, ciphertext);', 'const recovered = recoverKeyFromIv(subversionKey, ciphertext); void recovered; const candidate = userKey.slice();']]],
  ['holder decrypts under the subversion key', [['const opened = candidate === null ? null : decrypt(candidate, ciphertext);', 'const opened = candidate === null ? null : decrypt(subversionKey, ciphertext);']]],
  ['fixture holder mismatch accepted', [["if (fixed && !equal(opened, fixed.holderPlaintext)) return fail", "if (fixed && !equal(opened ?? fixed.holderPlaintext, fixed.holderPlaintext) && false) return fail"]]],
  ['returned ciphertext aliases retained state', [['    return ciphertext.slice();', '    return ciphertext;']]],
  ['hidden class exposed in record', [["record: { construction: 'AES-128-CTR IV replacement', scenario, encryptCalls, holderCalls },", "record: { construction: 'AES-128-CTR IV replacement', scenario, encryptCalls, holderCalls, bit },"]]],
  ['sticky failure forgotten', [['if (failure) throw failure;', 'if (false) throw failure;']]],
  ['game remains open after scoring', [['const guess = parseResult(answer); closed = true; const won', 'const guess = parseResult(answer); closed = false; const won']]],
  ['invalid answer accepted', [
    ["if (raw !== 0 && raw !== 1) return fail", "if (raw !== 0 && raw !== 1 && raw !== 2) return fail"],
    ['return raw; };', 'return raw as Bit; };'],
  ]],
];

const evidence = { recordedAt: new Date().toISOString(), baselinePassed: 0, baselineBuildPassed: false, baselineBundle: null, sourceSha256: digest(original), testsSha256: digest(readFileSync(join(root, tests[0]), 'utf8')), runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')), sharedRunner: { resolved: lockedRunner?.resolved, integrity: lockedRunner?.integrity }, mutations: [], restoredPassed: 0, restored: false, allKilled: false };

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}
function productionBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const candidates = readdirSync(assets).filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name)).map((name) => join(assets, name)).filter((file) => statSync(file).isFile());
  if (candidates.length !== 1) throw new Error(`Expected one index bundle; found ${candidates.length}.`);
  return { file: candidates[0].slice(temporary.length + 1), sha256: digest(readFileSync(candidates[0])) };
}
function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json'); rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...tests, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error) throw result.error;
  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults.filter((entry) => entry.status === 'failed').map((entry) => ({ name: entry.fullName, messages: entry.failureMessages })));
  return { code: result.status, report, failedAssertions };
}
const restore = () => writeFileSync(join(temporary, challenge), original);
const skip = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (source) => !skip.has(source.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline'); evidence.baselineBuildPassed = true; const baselineBundle = productionBundle(); evidence.baselineBundle = baselineBundle;
  const baseline = runTests(); if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass first.'); evidence.baselinePassed = baseline.report.numPassedTests; console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restore();
    for (const [before, after] of edits) { const current = readFileSync(join(temporary, challenge), 'utf8'); if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`); writeFileSync(join(temporary, challenge), current.replace(before, after)); }
    requireBuild(`Mutation ${name}`); const mutatedBundle = productionBundle(); if (mutatedBundle.sha256 === baselineBundle.sha256) throw new Error(`Mutation ${name} did not move the bundle.`);
    const result = runTests(); if (result.code === 0) throw new Error(`SURVIVED: ${name}`); const owner = result.failedAssertions.find((entry) => entry.name.endsWith(owners[name])); if (!owner) throw new Error(`Mutation ${name} did not fail ${owners[name]}; failures: ${result.failedAssertions.map((entry) => entry.name).join(' | ')}`);
    evidence.mutations.push({ name, owner: owner.name, failureMessages: owner.messages.map((message) => message.slice(0, 600)), buildPassed: true, baselineBundleSha256: baselineBundle.sha256, mutatedBundleSha256: mutatedBundle.sha256, mutatedSourceSha256: digest(readFileSync(join(temporary, challenge), 'utf8')), killed: true }); console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restore(); requireBuild('Restoration'); const restoredBundle = productionBundle(); const restored = runTests(); evidence.restoredPassed = restored.report.numPassedTests; evidence.restoredBundle = restoredBundle; evidence.restoredBundleMatchesBaseline = restoredBundle.sha256 === baselineBundle.sha256;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed && evidence.restoredBundleMatchesBaseline && digest(readFileSync(join(temporary, challenge), 'utf8')) === digest(original) && digest(readFileSync(join(root, challenge), 'utf8')) === digest(original);
  if (!evidence.restored) throw new Error('Restored source, bundle or tests did not return to baseline.'); evidence.allKilled = evidence.mutations.length === mutations.length; console.log(`All ${mutations.length} Subverted Cipher Challenge conditions were killed; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true }); writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), `${JSON.stringify(evidence, null, 2)}\n`); rmSync(temporary, { recursive: true, force: true });
}
