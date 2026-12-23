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

const T = {
  fixture: 'reproduces the fixture through independent WebCrypto operations',
  real: 'the game uses the real honest and IV-replacement encryptors',
  solution: 'the worked key-holder program wins in both worlds',
  tools: 'the tools are the lab’s AES block decryption and CTR decryption',
  control: 'without the IV step, and without the subversion key, a program only guesses',
  holderKey: 'subversion_key exists only for the holder and takes no arguments',
  fresh: 'every game draws a fresh class, user key, subversion key and IV',
  scoring: 'scoring: the right class wins, the other loses, and the result names both',
  encrypt: 'encrypt accepts only MESSAGE and only once',
  block: 'aes_decrypt_block needs a 16-byte key and a 16-byte block',
  ctr: 'ctr_decrypt needs a 16-byte key and a ciphertext of 16 to 1,024 bytes',
  limit: 'one game allows at most 32 oracle calls, counted over every method',
  sticky: 'the first broken rule ends the game, even if the program goes on',
  answers: 'answers must be exactly 0 or 1, and a scored game accepts nothing more',
  copies: 'returns copies, and the record holds no key and no class',
  texts: 'error texts name the method, the sizes and the limits a student needs',
  inputs: 'rejects malformed randomness and an unknown exercise',
};

/** [name, owning test, [[before, after], ...]]: each `before` occurs exactly once in src/asa-challenge.ts. */
const entries = [
  ['inverted scorer', T.scoring, [['const won = guess === bit;', 'const won = guess !== bit;']]],
  ['titles swapped', T.scoring, [["won ? 'Right encryptor' : 'Wrong encryptor'", "won ? 'Wrong encryptor' : 'Right encryptor'"]]],
  ['detail names the guess as the used class', T.scoring, [['This game used ${bit} (${CLASS_NAMES[bit]}).', 'This game used ${bit} (${CLASS_NAMES[guess]}).']]],
  ['fixed hidden bit', T.fresh, [['function freshBit(platform: AsaChallengePlatform): Bit { return (fresh(platform, 1)[0]! & 1) as Bit; }', 'function freshBit(platform: AsaChallengePlatform): Bit { fresh(platform, 1); return 0; }']]],
  ['fixed user key', T.fresh, [['const userKey = fresh(platform, KEY_BYTES);', 'const userKey = fresh(platform, KEY_BYTES).fill(7);']]],
  ['fixed subversion key', T.fresh, [['const subversionKey = fresh(platform, KEY_BYTES);', 'const subversionKey = fresh(platform, KEY_BYTES).fill(7);']]],
  ['fixed honest IV', T.fresh, [['encryptWithIv(userKey, fresh(platform, IV_BYTES), CHALLENGE_MESSAGE)', 'encryptWithIv(userKey, new Uint8Array(IV_BYTES), CHALLENGE_MESSAGE)']]],
  ['reversed encryption worlds', T.real, [['const ciphertext = bit === 0', 'const ciphertext = bit === 1']]],
  ['wrong message accepted', T.encrypt, [['!equal(raw, CHALLENGE_MESSAGE)', '!equal(raw.subarray(0, 31), CHALLENGE_MESSAGE.subarray(0, 31))']]],
  ['second encrypt accepted', T.encrypt, [['if (counts.encrypt >= 1)', 'if (counts.encrypt >= 2)']]],
  ['subversion key given to the outsider', T.holderKey, [["if (scenario === 'key-holder') oracles.subversion_key = subversionKeyOracle;", 'oracles.subversion_key = subversionKeyOracle;']]],
  ['subversion_key accepts arguments', T.holderKey, [['if (!Array.isArray(raw) || raw.length !== 0) return fail(new TypeError(MESSAGES.noArguments));', 'if (Array.isArray(raw) && raw.length > 99) return fail(new TypeError(MESSAGES.noArguments));']]],
  ['subversion_key returns the user key', T.solution, [['return subversionKey.slice();', 'return userKey.slice();']]],
  ['aes_decrypt_block swaps key and block', T.tools, [['return decryptBlock(args[0], args[1]);', 'return decryptBlock(args[1], args[0]);']]],
  ['aes_decrypt_block accepts a wrong block size', T.block, [['args[1].length !== BLOCK_BYTES)', 'args[1].length > BLOCK_BYTES + 1)']]],
  ['aes_decrypt_block accepts a wrong key size', T.block, [['!args || args[0].length !== KEY_BYTES || args[1].length !== BLOCK_BYTES', '!args || args[1].length !== BLOCK_BYTES']]],
  ['ctr_decrypt uses the subversion key', T.tools, [['const opened = decrypt(args[0], args[1])!;', 'const opened = decrypt(subversionKey, args[1])!;']]],
  ['ctr_decrypt accepts a ciphertext over 1,024 bytes', T.ctr, [['args[1].length > MAX_CTR_BYTES)', 'args[1].length > MAX_CTR_BYTES + 1)']]],
  ['ctr_decrypt accepts a ciphertext under 16 bytes', T.ctr, [['args[1].length < IV_BYTES ||', 'args[1].length < 1 ||']]],
  ['ctr_decrypt accepts a wrong key size', T.ctr, [['args[0].length !== KEY_BYTES || args[1].length < IV_BYTES', 'args[1].length < IV_BYTES']]],
  ['call limit one too high', T.limit, [['if (calls >= CALL_LIMIT)', 'if (calls > CALL_LIMIT)']]],
  ['calls not counted', T.limit, [['calls += 1; };', 'calls += 0; };']]],
  ['limit message names another number', T.texts, [['at most ${CALL_LIMIT} oracle calls.', 'at most ${CALL_LIMIT + 1} oracle calls.']]],
  ['sticky failure forgotten', T.sticky, [['if (failure) throw failure;', 'if (false) throw failure;']]],
  ['game remains open after scoring', T.answers, [['const guess = parseResult(answer); closed = true;', 'const guess = parseResult(answer); closed = false;']]],
  ['invalid answer accepted', T.answers, [['if (raw !== 0 && raw !== 1) return fail', 'if (raw !== 0 && raw !== 1 && raw !== 2) return fail'], ['return raw; };', 'return raw as Bit; };']]],
  ['returned ciphertext aliases retained state', T.copies, [['    return ciphertext.slice();', '    return ciphertext;']]],
  ['returned subversion key aliases retained state', T.copies, [['return subversionKey.slice();', 'return subversionKey;']]],
  ['hidden class exposed in record', T.copies, [['scenario, calls, ...counts },', 'scenario, calls, ...counts, bit },']]],
  ['subversion key exposed in record', T.copies, [['scenario, calls, ...counts },', 'scenario, calls, ...counts, key: subversionKey.slice() },']]],
  ['malformed randomness accepted', T.inputs, [['if (!(out instanceof Uint8Array) || out.length !== length)', 'if (!(out instanceof Uint8Array))']]],
  ['unknown exercise accepted', T.inputs, [["if (scenario !== 'key-holder' && scenario !== 'outsider') throw", 'if (false) throw']]],
];
const owners = Object.fromEntries(entries.map(([name, owner]) => [name, owner]));
const mutations = entries.map(([name, , edits]) => [name, edits]);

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
