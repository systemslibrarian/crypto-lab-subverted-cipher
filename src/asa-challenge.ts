import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { BLOCK_BYTES, decryptBlock, KEY_BYTES } from './subverted/block.js';
import { decrypt, encryptWithIv, IV_BYTES } from './subverted/ctr.js';
import { IvReplacementEncryptor } from './subverted/subvert-iv.js';
import { equal, utf8 } from './subverted/bytes.js';

/**
 * The Challenge game: one ciphertext of a known message, made either by the
 * honest encryptor (class 0: a fresh random IV) or by the IV-replacement
 * encryptor of exhibit 3 (class 1: the first IV is the user key enciphered
 * under the subversion key). In the key-holder exercise the program also gets
 * the subversion key and must itself turn the IV back into a candidate user
 * key; the oracle only offers the two AES steps as public tools, because
 * Python in the page has no AES. The outsider exercise has the same tools
 * without the subversion key.
 */
export type Bit = 0 | 1;
export type AsaScenario = 'key-holder' | 'outsider';
export const CHALLENGE_MESSAGE = utf8('subverted cipher known plaintext');
/** All oracle calls of one game together, far below the shared runner's 1,024. */
export const CALL_LIMIT = 32;
/** The longest ciphertext ctr_decrypt accepts: the 16-byte IV plus 1,008 bytes. */
export const MAX_CTR_BYTES = 1024;
export const CLASS_NAMES = ['honest encryptor', 'IV replacement'] as const;

export const MESSAGES = {
  closed: 'This game is already closed.',
  limit: `This game allows at most ${CALL_LIMIT} oracle calls.`,
  message: 'encrypt(message) accepts only the 32-byte public message MESSAGE.',
  encryptOnce: 'encrypt may be called only once per game.',
  noArguments: 'subversion_key() takes no arguments.',
  block: 'aes_decrypt_block(key, block) needs a 16-byte key and a 16-byte block.',
  ctr: `ctr_decrypt(key, ciphertext) needs a 16-byte key and a ciphertext of 16 to ${MAX_CTR_BYTES.toLocaleString('en-US')} bytes (the 16-byte IV first).`,
  answer: 'Return the number 0 or 1.',
} as const;

export interface AsaChallengePlatform { randomBytes(length: number): Uint8Array; }
const webPlatform: AsaChallengePlatform = { randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)) };

function fresh(platform: AsaChallengePlatform, length: number): Uint8Array {
  const out = platform.randomBytes(length);
  if (!(out instanceof Uint8Array) || out.length !== length) throw new Error('Random source returned an invalid byte string.');
  return out.slice();
}
function freshBit(platform: AsaChallengePlatform): Bit { return (fresh(platform, 1)[0]! & 1) as Bit; }

/** Two byte strings sent as oracle.f(a, b): the page receives them as a list of two. */
function pair(raw: unknown): [Uint8Array, Uint8Array] | null {
  if (!Array.isArray(raw) || raw.length !== 2) return null;
  const [first, second] = raw as unknown[];
  return first instanceof Uint8Array && second instanceof Uint8Array ? [first, second] : null;
}

export async function createAsaChallenge(scenario: AsaScenario, platform: AsaChallengePlatform = webPlatform): Promise<StudentGame<Bit>> {
  if (scenario !== 'key-holder' && scenario !== 'outsider') throw new TypeError('Unknown Challenge scenario.');
  const bit = freshBit(platform);
  const userKey = fresh(platform, KEY_BYTES);
  const subversionKey = fresh(platform, KEY_BYTES);
  const ciphertext = bit === 0
    ? encryptWithIv(userKey, fresh(platform, IV_BYTES), CHALLENGE_MESSAGE)
    : (await new IvReplacementEncryptor(subversionKey).encrypt(userKey, CHALLENGE_MESSAGE)).ct;

  const transcript: StudentQuery[] = [];
  const counts = { encrypt: 0, subversion_key: 0, aes_decrypt_block: 0, ctr_decrypt: 0 };
  let calls = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: Error): never => { failure ??= cause; throw failure; };
  const checkOpen = (): void => { if (failure) throw failure; if (closed) throw new Error(MESSAGES.closed); };
  /** Every call: closed or failed games refuse, then the game-wide call limit, then the method's own rules. */
  const begin = (): void => { checkOpen(); if (calls >= CALL_LIMIT) fail(new RangeError(MESSAGES.limit)); calls += 1; };
  const parseResult = (raw: unknown): Bit => { checkOpen(); if (raw !== 0 && raw !== 1) return fail(new TypeError(MESSAGES.answer)); return raw; };

  const encryptOracle = async (raw: unknown): Promise<WireValue> => {
    begin();
    if (!(raw instanceof Uint8Array) || !equal(raw, CHALLENGE_MESSAGE)) return fail(new TypeError(MESSAGES.message));
    if (counts.encrypt >= 1) return fail(new RangeError(MESSAGES.encryptOnce));
    counts.encrypt += 1;
    transcript.push({ method: 'encrypt', input: 'the 32-byte public message', output: `${ciphertext.length} bytes: the 16-byte IV, then 32 encrypted bytes` });
    return ciphertext.slice();
  };
  const subversionKeyOracle = async (raw: unknown): Promise<WireValue> => {
    begin();
    if (!Array.isArray(raw) || raw.length !== 0) return fail(new TypeError(MESSAGES.noArguments));
    counts.subversion_key += 1;
    transcript.push({ method: 'subversion_key', input: 'nothing', output: `${subversionKey.length} bytes (the subversion key)` });
    return subversionKey.slice();
  };
  const aesDecryptOracle = async (raw: unknown): Promise<WireValue> => {
    begin();
    const args = pair(raw);
    if (!args || args[0].length !== KEY_BYTES || args[1].length !== BLOCK_BYTES) return fail(new TypeError(MESSAGES.block));
    counts.aes_decrypt_block += 1;
    transcript.push({ method: 'aes_decrypt_block', input: 'a 16-byte key and a 16-byte block', output: '16 bytes' });
    return decryptBlock(args[0], args[1]);
  };
  const ctrDecryptOracle = async (raw: unknown): Promise<WireValue> => {
    begin();
    const args = pair(raw);
    if (!args || args[0].length !== KEY_BYTES || args[1].length < IV_BYTES || args[1].length > MAX_CTR_BYTES) return fail(new TypeError(MESSAGES.ctr));
    counts.ctr_decrypt += 1;
    const opened = decrypt(args[0], args[1])!; // never null: the length was checked above
    transcript.push({ method: 'ctr_decrypt', input: `a 16-byte key and a ${args[1].length}-byte ciphertext`, output: `${opened.length} bytes` });
    return opened;
  };

  const oracles: Record<string, (raw: unknown) => Promise<WireValue>> = { encrypt: encryptOracle };
  if (scenario === 'key-holder') oracles.subversion_key = subversionKeyOracle;
  oracles.aes_decrypt_block = aesDecryptOracle;
  oracles.ctr_decrypt = ctrDecryptOracle;
  return {
    oracles: Object.freeze(oracles), parseResult,
    finish: (answer: Bit) => {
      const guess = parseResult(answer); closed = true; const won = guess === bit;
      return {
        won, title: won ? 'Right encryptor' : 'Wrong encryptor',
        detail: `You answered ${guess} (${CLASS_NAMES[guess]}). This game used ${bit} (${CLASS_NAMES[bit]}).`,
        queries: transcript.map((q) => ({ ...q })),
        distinguishing: { bit, guess },
        record: { construction: 'AES-128-CTR, first-ciphertext IV replacement', scenario, calls, ...counts },
      };
    },
    dispose: () => { closed = true; userKey.fill(0); subversionKey.fill(0); ciphertext.fill(0); },
  };
}
