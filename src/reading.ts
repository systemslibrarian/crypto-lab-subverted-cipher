import { renderReadingSection, withReadingNotes, type ReadingData, type StudentExerciseCard } from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read before these notes were written. DOI metadata
 * was checked against Crossref on 12 December 2026. */
export const READING_DATA = {
  papers: {
    asa: {
      doi: '10.1007/978-3-662-44371-2_1',
      cite: 'Mihir Bellare, Kenneth G. Paterson, Phillip Rogaway, “Security of Symmetric Encryption against Mass Surveillance,” Lecture Notes in Computer Science, 2014, pp. 1–19',
      short: 'Bellare, Paterson and Rogaway (2014)', library: 'EP2014-0438', checkedUtc: '2026-12-12',
    },
    aes: {
      doi: '10.6028/NIST.FIPS.197-upd1',
      cite: 'National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197-upd1, 2023',
      short: 'FIPS 197-upd1 (2023)', library: 'CL11485', checkedUtc: '2026-12-12',
    },
    ctr: {
      doi: '10.6028/NIST.SP.800-38A',
      cite: 'M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST SP 800-38A, 2001',
      short: 'NIST SP 800-38A (2001)', library: 'CL11473', checkedUtc: '2026-12-12',
    },
    gcm: {
      doi: '10.6028/NIST.SP.800-38D',
      cite: 'M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST SP 800-38D, 2007',
      short: 'NIST SP 800-38D (2007)', library: 'CL11469', checkedUtc: '2026-12-12',
    },
    rfc6979: {
      doi: '10.17487/RFC6979',
      cite: 'T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, 2013',
      short: 'Pornin (2013)', library: 'CL21398', checkedUtc: '2026-12-12',
    },
  },
  exhibits: {
    'panel-honest': [
      { paper: 'aes', why: 'The current AES standard defines the real block cipher used throughout the lab; the page identifies the historical example vector separately.' },
      { paper: 'ctr', why: 'Section 6.5 and Appendix B define counter-mode operation and the complete uniqueness requirement for counter blocks.' },
    ],
    'panel-swap': [{ paper: 'asa', why: 'The introduction and security model separate correct decryption from resistance to a replaced encryption implementation.' }],
    'panel-iv': [{ paper: 'asa', why: 'Section 4.1 gives the stateful IV-replacement attack that carries the user key in the first ciphertext.' }],
    'panel-bias': [{ paper: 'asa', why: 'Section 4.2 gives the biased-ciphertext attack and its one-key-bit-per-ciphertext extraction rule.' }],
    'panel-budget': [{ paper: 'asa', why: 'The coin-budget analysis explains the failure probability measured by this exhibit.' }],
    'panel-unique': [
      { paper: 'asa', why: 'Section 5 defines unique ciphertexts and gives the stateful nonce-based construction used by the exhibit.' },
      { paper: 'gcm', why: 'The GCM authenticated-encryption definition governs the real AEAD instance and its nonce-uniqueness boundary.' },
      { paper: 'rfc6979', why: 'Deterministic signing is a comparison construction that removes one random choice without making a claim about surveillance resistance.' },
    ],
    challenge: [
      { paper: 'asa', why: 'The IV-replacement section supplies the two worlds: an honest random IV or a first IV equal to the encrypted user key.' },
      { paper: 'ctr', why: 'Counter-mode decryption supplies the known-plaintext check used by the key-holder distinguisher.' },
      { paper: 'aes', why: 'AES defines the block operation that the holder inverts to obtain its candidate user key.' },
    ],
  },
  labels: {
    'panel-honest': 'Exhibit 1 — Honest encryptor', 'panel-swap': 'Exhibit 2 — Swap the code',
    'panel-iv': 'Exhibit 3 — IV replacement', 'panel-bias': 'Exhibit 4 — Biased ciphertexts',
    'panel-budget': 'Exhibit 5 — How little randomness', 'panel-unique': 'Exhibit 6 — Nothing to choose',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard { return withReadingNotes(READING_DATA, id, card); }
export function readingSectionMarkup(): string { return renderReadingSection(READING_DATA); }
