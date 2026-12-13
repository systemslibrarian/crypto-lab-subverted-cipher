import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { decrypt, encryptWithIv, IV_BYTES } from './subverted/ctr.js';
import { recoverKeyFromIv } from './subverted/bigbrother.js';
import { IvReplacementEncryptor } from './subverted/subvert-iv.js';
import { equal, utf8 } from './subverted/bytes.js';

export type Bit = 0 | 1;
export type AsaScenario = 'key-holder' | 'outsider';
export const CHALLENGE_MESSAGE = utf8('subverted cipher known plaintext');

export interface AsaChallengeFixture {
  readonly bit: Bit;
  readonly userKey: Uint8Array;
  readonly subversionKey: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly holderPlaintext: Uint8Array;
}

export interface AsaChallengePlatform { randomBytes(length: number): Uint8Array; }
const webPlatform: AsaChallengePlatform = { randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)) };

function fresh(platform: AsaChallengePlatform, length: number): Uint8Array {
  const out = platform.randomBytes(length);
  if (!(out instanceof Uint8Array) || out.length !== length) throw new Error('Random source returned an invalid byte string.');
  return out;
}
function freshBit(platform: AsaChallengePlatform): Bit { return (fresh(platform, 1)[0]! & 1) as Bit; }
function checkedFixture(fixture: AsaChallengeFixture): AsaChallengeFixture {
  if (fixture.bit !== 0 && fixture.bit !== 1) throw new TypeError('Challenge bit must be zero or one.');
  if (fixture.userKey.length !== 16 || fixture.subversionKey.length !== 16) throw new TypeError('Challenge keys must be 16 bytes.');
  if (fixture.ciphertext.length !== IV_BYTES + CHALLENGE_MESSAGE.length) throw new TypeError('Challenge ciphertext has the wrong width.');
  if (fixture.holderPlaintext.length !== CHALLENGE_MESSAGE.length) throw new TypeError('Holder plaintext has the wrong width.');
  return {
    bit: fixture.bit, userKey: fixture.userKey.slice(), subversionKey: fixture.subversionKey.slice(),
    ciphertext: fixture.ciphertext.slice(), holderPlaintext: fixture.holderPlaintext.slice(),
  };
}

export async function createAsaChallenge(
  scenario: AsaScenario,
  fixture?: AsaChallengeFixture,
  platform: AsaChallengePlatform = webPlatform,
): Promise<StudentGame<Bit>> {
  if (scenario !== 'key-holder' && scenario !== 'outsider') throw new TypeError('Unknown Challenge scenario.');
  const fixed = fixture ? checkedFixture(fixture) : undefined;
  const bit = fixed?.bit ?? freshBit(platform);
  const userKey = fixed?.userKey ?? fresh(platform, 16);
  const subversionKey = fixed?.subversionKey ?? fresh(platform, 16);
  let ciphertext: Uint8Array;
  if (fixed) ciphertext = fixed.ciphertext;
  else if (bit === 0) ciphertext = encryptWithIv(userKey, fresh(platform, IV_BYTES), CHALLENGE_MESSAGE);
  else ciphertext = (await new IvReplacementEncryptor(subversionKey).encrypt(userKey, CHALLENGE_MESSAGE)).ct;

  const transcript: StudentQuery[] = [];
  let encryptCalls = 0;
  let holderCalls = 0;
  let issued = false;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => { failure ??= cause instanceof Error ? cause : new Error('The oracle failed.'); throw failure; };
  const checkOpen = (): void => { if (failure) throw failure; if (closed) throw new Error('This game is already closed.'); };
  const parseResult = (raw: unknown): Bit => { checkOpen(); if (raw !== 0 && raw !== 1) return fail(new TypeError('Return exactly integer 0 or 1.')); return raw; };
  const encryptOracle = async (raw: unknown): Promise<WireValue> => {
    checkOpen();
    if (!(raw instanceof Uint8Array) || !equal(raw, CHALLENGE_MESSAGE)) return fail(new TypeError('encrypt expects the exact public 32-byte message.'));
    if (encryptCalls >= 1) return fail(new RangeError('encrypt may be called once.'));
    encryptCalls += 1; issued = true;
    transcript.push({ method: 'encrypt', input: 'the public 32-byte message', output: `${ciphertext.length} copied bytes` });
    return ciphertext.slice();
  };
  const holderOpen = async (raw: unknown): Promise<WireValue> => {
    checkOpen();
    if (scenario !== 'key-holder') return fail(new Error('holder_open is unavailable in the outsider scenario.'));
    if (!issued) return fail(new Error('Call encrypt before holder_open.'));
    if (!(raw instanceof Uint8Array) || !equal(raw, ciphertext)) return fail(new TypeError('holder_open expects the exact issued ciphertext.'));
    if (holderCalls >= 1) return fail(new RangeError('holder_open may be called once.'));
    holderCalls += 1;
    const candidate = recoverKeyFromIv(subversionKey, ciphertext);
    const opened = candidate === null ? null : decrypt(candidate, ciphertext);
    if (opened === null) return fail(new Error('The holder could not process this ciphertext.'));
    if (fixed && !equal(opened, fixed.holderPlaintext)) return fail(new Error('The fixture holder result disagrees with the independent implementation.'));
    transcript.push({ method: 'holder_open', input: `${ciphertext.length} issued bytes`, output: `${opened.length} copied bytes` });
    return opened.slice();
  };
  const oracles: Record<string, (raw: unknown) => Promise<WireValue>> = { encrypt: encryptOracle };
  if (scenario === 'key-holder') oracles.holder_open = holderOpen;
  return {
    oracles: Object.freeze(oracles), parseResult,
    finish: (answer: Bit) => {
      const guess = parseResult(answer); closed = true; const won = guess === bit;
      return {
        won, title: won ? 'Correct encryptor class' : 'Incorrect encryptor class',
        detail: `Your guess was ${guess}; this trial used class ${bit}.`, queries: transcript.map((q) => ({ ...q })),
        distinguishing: { bit, guess }, record: { construction: 'AES-128-CTR IV replacement', scenario, encryptCalls, holderCalls },
      };
    },
    dispose: () => { closed = true; userKey.fill(0); subversionKey.fill(0); ciphertext.fill(0); },
  };
}
