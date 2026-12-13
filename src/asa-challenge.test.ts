import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { CHALLENGE_MESSAGE, createAsaChallenge, type AsaChallengeFixture, type AsaChallengePlatform, type Bit } from './asa-challenge.js';
import { equal } from './subverted/bytes.js';

interface Vectors {
  message_utf8: string; message_hex: string; user_key_hex: string; subversion_key_hex: string;
  honest_iv_hex: string; subverted_iv_hex: string; honest_ciphertext_hex: string; subverted_ciphertext_hex: string;
  honest_holder_plaintext_hex: string; subverted_holder_plaintext_hex: string;
}
const vectors = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as Vectors;
const fromHex = (value: string): Uint8Array => Uint8Array.from(value.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const userKey = fromHex(vectors.user_key_hex), subKey = fromHex(vectors.subversion_key_hex), honestIv = fromHex(vectors.honest_iv_hex);
function fixture(bit: Bit): AsaChallengeFixture {
  return { bit, userKey, subversionKey: subKey, ciphertext: fromHex(bit === 0 ? vectors.honest_ciphertext_hex : vectors.subverted_ciphertext_hex), holderPlaintext: fromHex(bit === 0 ? vectors.honest_holder_plaintext_hex : vectors.subverted_holder_plaintext_hex) };
}
async function ctr(key: Uint8Array, iv: Uint8Array, input: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-CTR', false, [usage]);
  return new Uint8Array(await crypto.subtle[usage]({ name: 'AES-CTR', counter: iv as BufferSource, length: 128 }, cryptoKey, input as BufferSource));
}
async function decryptBlock(key: Uint8Array, block: Uint8Array): Promise<Uint8Array> {
  const enc = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-CBC', false, ['encrypt']);
  const dec = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-CBC', false, ['decrypt']);
  const pad = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: block as BufferSource }, enc, new Uint8Array()));
  const joined = new Uint8Array(32); joined.set(block); joined.set(pad.subarray(0, 16), 16);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, dec, joined as BufferSource));
}
function scripted(bit: Bit): AsaChallengePlatform {
  const chunks = [Uint8Array.of(bit), userKey, subKey, honestIv].map((part) => part.slice());
  return { randomBytes(length) { const next = chunks.shift(); if (!next || next.length !== length) throw new Error(`wanted ${length}`); return next; } };
}

describe('Subverted Cipher Challenge contract', () => {
  it('reproduces the frozen adapter fixture through independent WebCrypto operations', async () => {
    expect(new TextDecoder().decode(CHALLENGE_MESSAGE)).toBe(vectors.message_utf8);
    expect(Buffer.from(CHALLENGE_MESSAGE).toString('hex')).toBe(vectors.message_hex);
    for (const bit of [0, 1] as const) {
      const f = fixture(bit), iv = f.ciphertext.subarray(0, 16), body = f.ciphertext.subarray(16);
      expect(Buffer.from(await ctr(userKey, iv, CHALLENGE_MESSAGE, 'encrypt')).toString('hex')).toBe(Buffer.from(body).toString('hex'));
      const candidate = await decryptBlock(subKey, iv);
      expect(await ctr(candidate, iv, body, 'decrypt')).toEqual(f.holderPlaintext);
    }
  });

  it('the holder comparison classifies both frozen worlds exactly', async () => {
    for (const bit of [0, 1] as const) {
      const game = await createAsaChallenge('key-holder', fixture(bit));
      const ciphertext = await game.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
      const opened = await game.oracles.holder_open(ciphertext) as Uint8Array;
      const guess = equal(opened, CHALLENGE_MESSAGE) ? 1 : 0;
      expect((await game.finish(guess)).won).toBe(true);
    }
  });

  it('uses the existing real IV-replacement and honest CTR implementations', async () => {
    for (const bit of [0, 1] as const) {
      const game = await createAsaChallenge('key-holder', undefined, scripted(bit));
      const ciphertext = await game.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
      expect(ciphertext).toEqual(fixture(bit).ciphertext);
      const opened = await game.oracles.holder_open(ciphertext) as Uint8Array;
      expect((await game.finish(equal(opened, CHALLENGE_MESSAGE) ? 1 : 0)).won).toBe(true);
    }
  });

  it('the outsider constant control is exactly one half on a paired fair prior', async () => {
    let wins = 0;
    for (const bit of [0, 1] as const) wins += Number((await (await createAsaChallenge('outsider', fixture(bit))).finish(0)).won);
    expect(wins).toBe(1);
    const outsider = await createAsaChallenge('outsider', fixture(0));
    expect(outsider.oracles).not.toHaveProperty('holder_open');
  });

  it('enforces exact messages, issued ciphertexts and one-call budgets with sticky failures', async () => {
    const wrongMessage = await createAsaChallenge('key-holder', fixture(1));
    await expect(wrongMessage.oracles.encrypt(new Uint8Array(32))).rejects.toThrow('exact public');
    await expect(wrongMessage.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow('exact public');
    const before = await createAsaChallenge('key-holder', fixture(1));
    await expect(before.oracles.holder_open(fixture(1).ciphertext)).rejects.toThrow('Call encrypt before');
    const repeat = await createAsaChallenge('key-holder', fixture(1));
    await repeat.oracles.encrypt(CHALLENGE_MESSAGE);
    await expect(repeat.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow('once');
    const holderRepeat = await createAsaChallenge('key-holder', fixture(1));
    const holderCiphertext = await holderRepeat.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
    await holderRepeat.oracles.holder_open(holderCiphertext);
    await expect(holderRepeat.oracles.holder_open(holderCiphertext)).rejects.toThrow('once');
    const alteredGame = await createAsaChallenge('key-holder', fixture(1));
    const altered = await alteredGame.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array; altered[20] ^= 1;
    await expect(alteredGame.oracles.holder_open(altered)).rejects.toThrow('exact issued ciphertext');
  });

  it('rejects wrong result types, malformed fixtures and post-close calls', async () => {
    const wrong = await createAsaChallenge('key-holder', fixture(0));
    expect(() => wrong.parseResult('0')).toThrow('integer 0 or 1');
    const wrongInteger = await createAsaChallenge('key-holder', fixture(0));
    expect(() => wrongInteger.parseResult(2)).toThrow('integer 0 or 1');
    const malformed = { ...fixture(0), ciphertext: fixture(0).ciphertext.slice(1) };
    await expect(createAsaChallenge('key-holder', malformed)).rejects.toThrow('wrong width');
    await expect(createAsaChallenge('key-holder', { ...fixture(0), bit: 2 as never })).rejects.toThrow('zero or one');
    await expect(createAsaChallenge('key-holder', { ...fixture(0), userKey: userKey.slice(1) })).rejects.toThrow('16 bytes');
    await expect(createAsaChallenge('key-holder', { ...fixture(0), subversionKey: subKey.slice(1) })).rejects.toThrow('16 bytes');
    const inconsistent = { ...fixture(1), holderPlaintext: new Uint8Array(32) };
    const inconsistentGame = await createAsaChallenge('key-holder', inconsistent);
    const inconsistentCiphertext = await inconsistentGame.oracles.encrypt(CHALLENGE_MESSAGE);
    await expect(inconsistentGame.oracles.holder_open(inconsistentCiphertext)).rejects.toThrow('fixture holder result disagrees');
    await expect(createAsaChallenge('unknown' as never, fixture(0))).rejects.toThrow('Unknown');
    const closed = await createAsaChallenge('key-holder', fixture(0)); await closed.finish(0);
    await expect(closed.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow('already closed');
  });

  it('returns independent copies and exposes no key, class or random state in the record', async () => {
    const source = fixture(1); const original = source.ciphertext.slice();
    const game = await createAsaChallenge('key-holder', source);
    const returned = await game.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array; returned.fill(0);
    await expect(game.oracles.holder_open(original)).resolves.toEqual(source.holderPlaintext);
    expect(source.ciphertext).toEqual(original);
    const clean = await createAsaChallenge('key-holder', source); const result = await clean.finish(1);
    expect(result.record).not.toHaveProperty('bit'); expect(result.record).not.toHaveProperty('userKey'); expect(result.record).not.toHaveProperty('subversionKey');
    clean.dispose?.(); expect(source.userKey).toEqual(userKey); expect(source.subversionKey).toEqual(subKey);
  });

  it('rejects malformed platform randomness', async () => {
    await expect(createAsaChallenge('key-holder', undefined, { randomBytes: (length) => new Uint8Array(length - 1) })).rejects.toThrow('invalid byte string');
  });
});
