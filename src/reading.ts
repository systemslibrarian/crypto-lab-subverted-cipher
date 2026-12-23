import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). Relevant sections
 * were read before its notes were written. DOI metadata was checked against Crossref on
 * 12 December 2026. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at three sources from inside its own panel: the Further reading
 * entries with these DOIs, under the short names the card's links show. */
const ASA = '10.1007/978-3-662-44371-2_1';
const CTR = '10.6028/NIST.SP.800-38A';
const AES = '10.6028/NIST.FIPS.197-upd1';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [ASA]: 'Bellare, Paterson and Rogaway (2014)',
  [CTR]: 'NIST SP 800-38A (2001)',
  [AES]: 'FIPS 197-upd1 (2023)',
};

function paperFromList(doi: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge cites ${doi}, which is not in src/reading.json.`);
  return {
    doi,
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[doi]!,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The Further reading entries the Challenge card cites, with the card's own sentence. The same
 * sentences close those entries' notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: ASA, why: 'The IV-replacement attack gives the two encryptors of this game: an honest random IV, or a first IV that is the user key encrypted under the subversion key.' },
    { paper: CTR, why: 'Counter-mode decryption is how your program tests a candidate key on the message it knows.' },
    { paper: AES, why: 'AES decryption of one block is how the key holder turns the IV back into the user key.' },
  ],
} as const;

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((doi) => [doi, paperFromList(doi)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
