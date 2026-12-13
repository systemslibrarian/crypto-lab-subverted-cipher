import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { READING_DATA, readingSectionMarkup, withReading } from './reading.js';

const expected = ['10.1007/978-3-662-44371-2_1', '10.6028/NIST.FIPS.197-upd1', '10.6028/NIST.SP.800-38A', '10.6028/NIST.SP.800-38D', '10.17487/RFC6979'] as const;

describe('Further reading data', () => {
  it('pins the five selected catalog sources and Crossref check date', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.doi)).toEqual(expected);
    expect(Object.values(READING_DATA.papers).map((paper) => paper.library)).toEqual(['EP2014-0438', 'CL11485', 'CL11473', 'CL11469', 'CL21398']);
    expect(Object.values(READING_DATA.papers).every((paper) => paper.checkedUtc === '2026-12-12')).toBe(true);
    const markup = readingSectionMarkup();
    for (const doi of expected) { expect(markup).toContain(`href="https://doi.org/${doi}"`); expect(markup).toContain(`>doi:${doi}</a>`); }
  });

  it('names only real exhibit ids and keeps audited Challenge prose free of decimal fractions', () => {
    const source = readFileSync('index.html', 'utf8');
    for (const id of ['panel-honest', 'panel-swap', 'panel-iv', 'panel-bias', 'panel-budget', 'panel-unique', 'panel-challenge']) expect(source).toContain(`id="${id}"`);
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps README DOI links synchronized', () => {
    const readme = readFileSync('README.md', 'utf8');
    for (const doi of expected) expect(readme).toContain(`doi:${doi}`);
  });
});
