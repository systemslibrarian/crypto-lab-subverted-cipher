import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  CALL_LIMIT, CHALLENGE_MESSAGE, CLASS_NAMES, createAsaChallenge, MAX_CTR_BYTES, MESSAGES,
  type AsaChallengePlatform, type AsaScenario, type Bit,
} from './asa-challenge.js';
import { HOLDER_SOLUTION, HOLDER_STARTER, OUTSIDER_SOLUTION, OUTSIDER_STARTER } from './challenge-programs.js';
import { NIST_F51 } from './subverted/vectors.js';

interface Vectors {
  message_utf8: string; message_hex: string; user_key_hex: string; subversion_key_hex: string;
  honest_iv_hex: string; subverted_iv_hex: string; honest_ciphertext_hex: string; subverted_ciphertext_hex: string;
  honest_holder_plaintext_hex: string; subverted_holder_plaintext_hex: string;
}
const vectors = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as Vectors;
const fromHex = (value: string): Uint8Array => Uint8Array.from(value.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const hex = (value: Uint8Array): string => Buffer.from(value).toString('hex');
const userKey = fromHex(vectors.user_key_hex), subKey = fromHex(vectors.subversion_key_hex), honestIv = fromHex(vectors.honest_iv_hex);
const worldCiphertext = (bit: Bit): Uint8Array => fromHex(bit === 0 ? vectors.honest_ciphertext_hex : vectors.subverted_ciphertext_hex);
const worldOpened = (bit: Bit): Uint8Array => fromHex(bit === 0 ? vectors.honest_holder_plaintext_hex : vectors.subverted_holder_plaintext_hex);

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
/** Hands out the fixture's values in the order the game draws them: bit, user key, subversion key, honest IV. */
function scripted(bit: Bit, draws: number[] = []): AsaChallengePlatform {
  const chunks = [Uint8Array.of(bit), userKey, subKey, honestIv].map((part) => part.slice());
  return { randomBytes(length) { draws.push(length); const next = chunks.shift(); if (!next || next.length !== length) throw new Error(`wanted ${length}`); return next; } };
}
const game = (bit: Bit, scenario: AsaScenario = 'key-holder') => createAsaChallenge(scenario, scripted(bit));

/** The worked key-holder program, step by step, as the oracle sees it. */
async function holderSolution(oracles: Record<string, (raw: unknown) => Promise<unknown>>): Promise<{ guess: Bit; opened: Uint8Array }> {
  const ciphertext = await oracles.encrypt!(CHALLENGE_MESSAGE) as Uint8Array;
  const key = await oracles.subversion_key!([]) as Uint8Array;
  const candidate = await oracles.aes_decrypt_block!([key, ciphertext.slice(0, 16)]) as Uint8Array;
  const opened = await oracles.ctr_decrypt!([candidate, ciphertext]) as Uint8Array;
  return { guess: hex(opened) === hex(CHALLENGE_MESSAGE) ? 1 : 0, opened };
}

describe('Subverted Cipher Challenge contract', () => {
  it('reproduces the fixture through independent WebCrypto operations', async () => {
    expect(new TextDecoder().decode(CHALLENGE_MESSAGE)).toBe(vectors.message_utf8);
    expect(hex(CHALLENGE_MESSAGE)).toBe(vectors.message_hex);
    expect(CHALLENGE_MESSAGE).toHaveLength(32);
    for (const bit of [0, 1] as const) {
      const ciphertext = worldCiphertext(bit), iv = ciphertext.subarray(0, 16), body = ciphertext.subarray(16);
      expect(hex(await ctr(userKey, iv, CHALLENGE_MESSAGE, 'encrypt'))).toBe(hex(body));
      const candidate = await decryptBlock(subKey, iv);
      expect(await ctr(candidate, iv, body, 'decrypt')).toEqual(worldOpened(bit));
    }
    expect(hex(await decryptBlock(subKey, fromHex(vectors.subverted_iv_hex)))).toBe(vectors.user_key_hex);
  });

  it('the game uses the real honest and IV-replacement encryptors', async () => {
    for (const bit of [0, 1] as const) {
      const draws: number[] = [];
      const played = await createAsaChallenge('key-holder', scripted(bit, draws));
      expect(await played.oracles.encrypt(CHALLENGE_MESSAGE)).toEqual(worldCiphertext(bit));
      expect(draws).toEqual(bit === 0 ? [1, 16, 16, 16] : [1, 16, 16]);
    }
  });

  it('the worked key-holder program wins in both worlds', async () => {
    for (const bit of [0, 1] as const) {
      const played = await game(bit);
      const { guess, opened } = await holderSolution(played.oracles);
      expect(opened).toEqual(worldOpened(bit));
      expect(guess).toBe(bit);
      expect((await played.finish(guess)).won).toBe(true);
    }
  });

  it('the tools are the lab’s AES block decryption and CTR decryption', async () => {
    const played = await game(1, 'outsider');
    expect(hex(await played.oracles.aes_decrypt_block([subKey, fromHex(vectors.subverted_iv_hex)]) as Uint8Array)).toBe(vectors.user_key_hex);
    // The NIST vector's key equals the fixture's subversion key, so the CTR check below runs in a game
    // with fresh random keys: a tool that used a game key instead of its argument would fail it.
    expect(hex(NIST_F51.key)).toBe(vectors.subversion_key_hex);
    const nist = new Uint8Array([...NIST_F51.counter, ...NIST_F51.ciphertext]);
    const random = await createAsaChallenge('key-holder');
    expect(hex(await random.oracles.ctr_decrypt([NIST_F51.key, nist]) as Uint8Array)).toBe(hex(NIST_F51.plaintext));
    expect(hex(await random.oracles.aes_decrypt_block([subKey, fromHex(vectors.subverted_iv_hex)]) as Uint8Array)).toBe(vectors.user_key_hex);
    expect(hex(await played.oracles.ctr_decrypt([NIST_F51.key, nist]) as Uint8Array)).toBe(hex(NIST_F51.plaintext));
    expect(await played.oracles.ctr_decrypt([NIST_F51.key, NIST_F51.counter])).toEqual(new Uint8Array());
  });

  it('without the IV step, and without the subversion key, a program only guesses', async () => {
    let control = 0, constant = 0;
    for (const bit of [0, 1] as const) {
      // The control: the worked program with its key idea removed (it decrypts under the subversion key itself).
      const played = await game(bit);
      const ciphertext = await played.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
      const opened = await played.oracles.ctr_decrypt([await played.oracles.subversion_key([]), ciphertext]) as Uint8Array;
      control += Number((await played.finish(hex(opened) === hex(CHALLENGE_MESSAGE) ? 1 : 0)).won);
      constant += Number((await (await game(bit, 'outsider')).finish(0)).won);
    }
    expect(control).toBe(1);
    expect(constant).toBe(1);
  });

  it('subversion_key exists only for the holder and takes no arguments', async () => {
    const outsider = await game(0, 'outsider');
    expect(Object.keys(outsider.oracles)).toEqual(['encrypt', 'aes_decrypt_block', 'ctr_decrypt']);
    const holder = await game(0);
    expect(Object.keys(holder.oracles)).toEqual(['encrypt', 'subversion_key', 'aes_decrypt_block', 'ctr_decrypt']);
    expect(await holder.oracles.subversion_key([])).toEqual(subKey);
    expect(await holder.oracles.subversion_key([])).toEqual(subKey);
    for (const wrong of [[subKey], subKey, 0, 'key']) {
      await expect((await game(0)).oracles.subversion_key(wrong)).rejects.toThrow(MESSAGES.noArguments);
    }
  });

  it('every game draws a fresh class, user key, subversion key and IV', async () => {
    const bits = new Set<number>(), ciphertexts = new Set<string>(), subversionKeys = new Set<string>(), userKeys = new Set<string>(), honestIvs: string[] = [];
    const games = 48;
    for (let index = 0; index < games; index += 1) {
      const played = await createAsaChallenge('key-holder');
      const ciphertext = await played.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
      const key = await played.oracles.subversion_key([]) as Uint8Array;
      const { guess } = await holderSolution({ ...played.oracles, encrypt: async () => ciphertext });
      bits.add(guess); ciphertexts.add(hex(ciphertext)); subversionKeys.add(hex(key));
      if (guess === 1) userKeys.add(hex(await played.oracles.aes_decrypt_block([key, ciphertext.slice(0, 16)]) as Uint8Array));
      if (guess === 0) { userKeys.add(`honest ${index}`); honestIvs.push(hex(ciphertext.slice(0, 16))); }
      expect((await played.finish(guess)).won).toBe(true);
    }
    // Both classes appear in 48 fair games except with probability 2^-47.
    expect([...bits].sort()).toEqual([0, 1]);
    expect(ciphertexts.size).toBe(games);
    expect(subversionKeys.size).toBe(games);
    expect(userKeys.size).toBe(games);
    expect(honestIvs.length).toBeGreaterThan(1);
    expect(new Set(honestIvs).size).toBe(honestIvs.length);
  });

  it('scoring: the right class wins, the other loses, and the result names both', async () => {
    for (const bit of [0, 1] as const) {
      const right = await (await game(bit)).finish(bit);
      expect(right).toMatchObject({ won: true, title: 'Right encryptor', distinguishing: { bit, guess: bit } });
      expect(right.detail).toBe(`You answered ${bit} (${CLASS_NAMES[bit]}). This game used ${bit} (${CLASS_NAMES[bit]}).`);
      const other = (1 - bit) as Bit;
      const wrong = await (await game(bit)).finish(other);
      expect(wrong).toMatchObject({ won: false, title: 'Wrong encryptor', distinguishing: { bit, guess: other } });
      expect(wrong.detail).toBe(`You answered ${other} (${CLASS_NAMES[other]}). This game used ${bit} (${CLASS_NAMES[bit]}).`);
    }
    expect(CLASS_NAMES).toEqual(['honest encryptor', 'IV replacement']);
  });

  it('encrypt accepts only MESSAGE and only once', async () => {
    for (const wrong of [new Uint8Array(32), CHALLENGE_MESSAGE.slice(0, 31), 'subverted cipher known plaintext', [CHALLENGE_MESSAGE], []]) {
      await expect((await game(1)).oracles.encrypt(wrong)).rejects.toThrow(MESSAGES.message);
    }
    const repeat = await game(1);
    await repeat.oracles.encrypt(CHALLENGE_MESSAGE);
    await expect(repeat.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow(MESSAGES.encryptOnce);
  });

  it('aes_decrypt_block needs a 16-byte key and a 16-byte block', async () => {
    const block = fromHex(vectors.subverted_iv_hex);
    for (const wrong of [[subKey.slice(1), block], [subKey, block.slice(1)], [subKey, new Uint8Array(17)], [new Uint8Array(32), block], [subKey], [subKey, block, block], subKey, [hex(subKey), block], []]) {
      await expect((await game(1)).oracles.aes_decrypt_block(wrong)).rejects.toThrow(MESSAGES.block);
    }
  });

  it('ctr_decrypt needs a 16-byte key and a ciphertext of 16 to 1,024 bytes', async () => {
    const ok = await game(1);
    await expect(ok.oracles.ctr_decrypt([userKey, new Uint8Array(MAX_CTR_BYTES)])).resolves.toHaveLength(MAX_CTR_BYTES - 16);
    await expect(ok.oracles.ctr_decrypt([userKey, new Uint8Array(16)])).resolves.toHaveLength(0);
    for (const wrong of [[userKey, new Uint8Array(15)], [userKey, new Uint8Array(MAX_CTR_BYTES + 1)], [userKey.slice(1), new Uint8Array(48)], [new Uint8Array(32), new Uint8Array(48)], [userKey], [userKey, new Uint8Array(48), userKey], new Uint8Array(48), [userKey, 'ciphertext']]) {
      await expect((await game(1)).oracles.ctr_decrypt(wrong)).rejects.toThrow(MESSAGES.ctr);
    }
  });

  it('one game allows at most 32 oracle calls, counted over every method', async () => {
    expect(CALL_LIMIT).toBe(32);
    const played = await game(0);
    await played.oracles.encrypt(CHALLENGE_MESSAGE);
    for (let call = 1; call < CALL_LIMIT; call += 1) {
      const method = ['subversion_key', 'aes_decrypt_block', 'ctr_decrypt'][call % 3]!;
      await played.oracles[method]!(method === 'subversion_key' ? [] : [subKey, new Uint8Array(16)]);
    }
    await expect(played.oracles.subversion_key([])).rejects.toThrow(MESSAGES.limit);
    const fresh = await game(0);
    for (let call = 0; call < CALL_LIMIT; call += 1) await fresh.oracles.aes_decrypt_block([subKey, new Uint8Array(16)]);
    await expect(fresh.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow(MESSAGES.limit);
  });

  it('the first broken rule ends the game, even if the program goes on', async () => {
    const played = await game(1);
    await expect(played.oracles.encrypt(new Uint8Array(32))).rejects.toThrow(MESSAGES.message);
    await expect(played.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow(MESSAGES.message);
    await expect(played.oracles.subversion_key([])).rejects.toThrow(MESSAGES.message);
    expect(() => played.parseResult(1)).toThrow(MESSAGES.message);
  });

  it('answers must be exactly 0 or 1, and a scored game accepts nothing more', async () => {
    for (const wrong of ['0', 2, -1, true, null, 0.5, [1]]) {
      const played = await game(0);
      expect(() => played.parseResult(wrong)).toThrow(MESSAGES.answer);
    }
    const closed = await game(0); await closed.finish(0);
    await expect(closed.oracles.encrypt(CHALLENGE_MESSAGE)).rejects.toThrow(MESSAGES.closed);
    await expect(closed.oracles.aes_decrypt_block([subKey, new Uint8Array(16)])).rejects.toThrow(MESSAGES.closed);
    expect(() => closed.parseResult(0)).toThrow(MESSAGES.closed);
  });

  it('returns copies, and the record holds no key and no class', async () => {
    const played = await game(1);
    const returned = await played.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array; returned.fill(0);
    const key = await played.oracles.subversion_key([]) as Uint8Array; key.fill(0);
    const { guess } = await holderSolution({ ...played.oracles, encrypt: async () => worldCiphertext(1) });
    expect(guess).toBe(1);
    expect(await played.oracles.subversion_key([])).toEqual(subKey);
    const result = await played.finish(1);
    expect(result.record).toEqual({ construction: 'AES-128-CTR, first-ciphertext IV replacement', scenario: 'key-holder', calls: 6, encrypt: 1, subversion_key: 3, aes_decrypt_block: 1, ctr_decrypt: 1 });
    const text = JSON.stringify(result.record, (_key, value: unknown) => (value instanceof Uint8Array ? hex(value) : value)) + JSON.stringify(result.queries);
    for (const secret of [vectors.user_key_hex, vectors.subversion_key_hex]) expect(text).not.toContain(secret);
    expect(result.queries.map((query) => query.method)).toEqual(['encrypt', 'subversion_key', 'subversion_key', 'aes_decrypt_block', 'ctr_decrypt', 'subversion_key']);
    // dispose() wipes the game's own keys and ciphertext; what the program already received must not change.
    const kept = await game(1);
    const ciphertext = await kept.oracles.encrypt(CHALLENGE_MESSAGE) as Uint8Array;
    const subversionKey = await kept.oracles.subversion_key([]) as Uint8Array;
    kept.dispose?.();
    expect(ciphertext).toEqual(worldCiphertext(1));
    expect(subversionKey).toEqual(subKey);
    await expect(kept.oracles.subversion_key([])).rejects.toThrow(MESSAGES.closed);
  });

  it('error texts name the method, the sizes and the limits a student needs', () => {
    expect(MESSAGES).toEqual({
      closed: 'This game is already closed.',
      limit: 'This game allows at most 32 oracle calls.',
      message: 'encrypt(message) accepts only the 32-byte public message MESSAGE.',
      encryptOnce: 'encrypt may be called only once per game.',
      noArguments: 'subversion_key() takes no arguments.',
      block: 'aes_decrypt_block(key, block) needs a 16-byte key and a 16-byte block.',
      ctr: 'ctr_decrypt(key, ciphertext) needs a 16-byte key and a ciphertext of 16 to 1,024 bytes (the 16-byte IV first).',
      answer: 'Return the number 0 or 1.',
    });
  });

  it('the take-home kit uses the same limits and error texts', () => {
    const kit = readFileSync('python/oracle.py', 'utf8');
    for (const text of Object.values(MESSAGES)) expect(kit).toContain(JSON.stringify(text));
    expect(kit).toContain(`CALL_LIMIT = ${CALL_LIMIT}\n`);
    expect(kit).toContain(`MAX_CTR_BYTES = ${MAX_CTR_BYTES}\n`);
    expect(kit).toContain(`MESSAGE = b${JSON.stringify(new TextDecoder().decode(CHALLENGE_MESSAGE))}\n`);
    expect(kit).toContain(`CLASS_NAMES = (${CLASS_NAMES.map((name) => JSON.stringify(name)).join(', ')})\n`);
  });

  it('rejects malformed randomness and an unknown exercise', async () => {
    await expect(createAsaChallenge('key-holder', { randomBytes: (length) => new Uint8Array(length + 1) })).rejects.toThrow('invalid byte string');
    await expect(createAsaChallenge('unknown' as never)).rejects.toThrow('Unknown Challenge scenario.');
  });

  it('the page and the take-home kit show the same programs', () => {
    expect(readFileSync('python/starters/key_holder.py', 'utf8')).toBe(HOLDER_STARTER);
    expect(readFileSync('python/solutions/key_holder.py', 'utf8')).toBe(HOLDER_SOLUTION);
    expect(readFileSync('python/starters/outsider.py', 'utf8')).toBe(OUTSIDER_STARTER);
    expect(readFileSync('python/solutions/outsider.py', 'utf8')).toBe(OUTSIDER_SOLUTION);
  });
});
