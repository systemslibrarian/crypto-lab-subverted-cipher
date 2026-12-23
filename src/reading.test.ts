import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST, withReading } from './reading.js';

const expected = ['10.1007/978-3-662-44371-2_1', '10.1145/2810103.2813681', '10.1007/978-3-662-48116-5_28', '10.46586/tosc.v2021.i2.389-422', '10.6028/NIST.FIPS.197-upd1', '10.6028/NIST.SP.800-38A', '10.6028/NIST.SP.800-38D', '10.17487/RFC6979'] as const;

/** The exhibits the notes name, with the element id of each one's tab panel. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Exhibit 1 — Honest encryptor': 'panel-honest',
  'Exhibit 2 — Swap the code': 'panel-swap',
  'Exhibit 3 — IV replacement': 'panel-iv',
  'Exhibit 4 — Biased ciphertexts': 'panel-bias',
  'Exhibit 5 — How little randomness': 'panel-budget',
  'Exhibit 6 — Nothing to choose': 'panel-unique',
  Challenge: 'panel-challenge',
};

const page = readFileSync('index.html', 'utf8');

describe('Further reading data', () => {
  it('pins the eight selected catalog sources and their check dates', () => {
    expect(READING_LIST.map((record) => record.doi)).toEqual(expected);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual(['EP2014-0438', 'EP2015-0808', 'EP2015-0748', 'CL1426', 'CL11485', 'CL11473', 'CL11469', 'CL21398']);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual(['2026-12-12', '2026-12-23', '2026-12-23', '2026-12-23', '2026-12-12', '2026-12-12', '2026-12-12', '2026-12-12']);
    const markup = page.slice(page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'), page.indexOf('<!-- END GENERATED FURTHER READING -->'));
    for (const doi of expected) { expect(markup).toContain(`href="https://doi.org/${doi}"`); expect(markup).toContain(`>doi:${doi}</a>`); }
  });

  it('names only real exhibit ids and keeps audited Challenge prose free of decimal fractions', () => {
    for (const id of ['panel-honest', 'panel-swap', 'panel-iv', 'panel-bias', 'panel-budget', 'panel-unique', 'panel-challenge']) expect(page).toContain(`id="${id}"`);
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(/, (?=Exhibit |Challenge)/)) {
        named.add(label);
        expect(record.note).toContain(`${label}: `);
        expect(page).toContain(`id="${EXHIBIT_IDS[label]}"`);
      }
    }
    expect([...named].sort()).toEqual(Object.keys(EXHIBIT_IDS).sort());
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes).toHaveLength(3);
    expect(card.links).toHaveLength(3);
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
    // The Challenge card's sentence is the one that closes that source's Further reading note.
    for (const { paper, why } of EXHIBIT_NOTES.challenge) {
      expect(READING_LIST.find((record) => record.doi === paper)?.note.endsWith(`Challenge: ${why}`)).toBe(true);
    }
  });

  it('keeps README DOI links synchronized', () => {
    const readme = readFileSync('README.md', 'utf8');
    for (const doi of expected) expect(readme).toContain(`doi:${doi}`);
  });
});
