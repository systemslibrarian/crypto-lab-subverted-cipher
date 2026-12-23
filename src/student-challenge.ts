import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { CALL_LIMIT, createAsaChallenge } from './asa-challenge.js';
import { HOLDER_SOLUTION, HOLDER_STARTER, OUTSIDER_SOLUTION, OUTSIDER_STARTER } from './challenge-programs.js';
import { withReading } from './reading.js';

export { HOLDER_SOLUTION, HOLDER_STARTER, OUTSIDER_SOLUTION, OUTSIDER_STARTER };

const TOOLS = `oracle.aes_decrypt_block(key, block) returns the AES decryption of one 16-byte block. oracle.ctr_decrypt(key, ciphertext) decrypts a whole ciphertext with AES-CTR; its first 16 bytes are the IV.`;
const RETURN = 'def adversary(oracle) -> int: return 0 (honest encryptor) or 1 (IV replacement).';
const ENCRYPT = 'oracle.encrypt(MESSAGE) returns the 48-byte ciphertext, once per game.';
const METRIC = 'Success rate: the share of games in which your answer is the class the game used. Guessing wins 50% of games. Advantage = 2 × success rate − 1: 0 for guessing, 1 for always right.';

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'key-holder', label: 'Key holder',
    description: 'You hold the subversion key, as in the part of exhibit 3 called “What the holder of the subversion key sees”. Find out which encryptor made the ciphertext.',
    inputHint: `Each game uses a new user key and a new subversion key. The ciphertext is 48 bytes: the 16-byte IV, then the 32 encrypted bytes of MESSAGE = b"subverted cipher known plaintext".`,
    apiHint: `${RETURN} ${ENCRYPT} oracle.subversion_key() returns the 16-byte subversion key. ${TOOLS} At most ${CALL_LIMIT} oracle calls per game.`,
    metric: { kind: 'distinguishing', explanation: METRIC },
    card: withReading('challenge', {
      construction: 'AES-128 in counter mode (CTR) with a 16-byte IV, as in exhibit 1, and the IV-replacement encryptor of exhibit 3. The game uses the lab’s own AES code.',
      game: 'Each game picks class 0 or class 1 at random, then encrypts MESSAGE once. Return 0 if the honest encryptor made the ciphertext, or 1 if the IV-replacement encryptor made it.',
      budget: `encrypt: once per game. All oracle calls together: at most ${CALL_LIMIT} per game.`,
      predict: 'What success rate can the holder of the subversion key reach? How often could an honest ciphertext pass your test by chance?',
    }),
    starter: 'async function attack(oracle) { await oracle.encrypt(new TextEncoder().encode("subverted cipher known plaintext")); return 0; }',
    python: { starter: HOLDER_STARTER, apiHint: `${RETURN} ${ENCRYPT} oracle.subversion_key() returns the 16-byte subversion key. ${TOOLS} At most ${CALL_LIMIT} oracle calls per game.` },
    worked: {
      source: 'async function attack(oracle) { return 0; }', pythonSource: HOLDER_SOLUTION,
      title: 'Turn the IV back into the user key',
      prediction: 'Success rate 100%. An honest ciphertext passes the test only if its random IV happens to turn into a key that decrypts it to MESSAGE. That chance is far too small to ever see.',
      explanation: 'The IV-replacement encryptor makes its first IV with one AES step: IV = AES(subversion key, user key). With the subversion key you can undo that step with AES decryption, and you get the user key back. You test this candidate key on the message you know: only the real user key decrypts the ciphertext to MESSAGE. An honest IV is random, so undoing the step gives a random key, and the test fails. The fix is in exhibit 6: a scheme in which each message has exactly one valid ciphertext, so the encryptor has no IV to choose.',
    },
    createGame: () => createAsaChallenge('key-holder'),
  },
  {
    id: 'outsider', label: 'Outsider',
    description: 'The same game, but you do not have the subversion key. Can you still tell the two encryptors apart?',
    inputHint: 'Each game uses a new user key and a new subversion key. You get the same 48-byte ciphertext and the same AES tools, but no subversion_key().',
    apiHint: `${RETURN} ${ENCRYPT} ${TOOLS} At most ${CALL_LIMIT} oracle calls per game.`,
    metric: { kind: 'distinguishing', explanation: METRIC },
    card: withReading('challenge', {
      construction: 'The same honest and IV-replacement encryptors as in the key-holder exercise.',
      game: 'Each game picks class 0 or class 1 at random, then encrypts MESSAGE once. Return 0 (honest encryptor) or 1 (IV replacement).',
      budget: `encrypt: once per game. All oracle calls together: at most ${CALL_LIMIT} per game.`,
      predict: 'Without the subversion key, what success rate do you expect? Is it better than guessing?',
    }),
    starter: 'async function attack(oracle) { await oracle.encrypt(new TextEncoder().encode("subverted cipher known plaintext")); return 0; }',
    python: { starter: OUTSIDER_STARTER, apiHint: `${RETURN} ${ENCRYPT} ${TOOLS} There is no subversion_key() in this exercise. At most ${CALL_LIMIT} oracle calls per game.` },
    worked: {
      source: 'async function attack(oracle) { return 0; }', pythonSource: OUTSIDER_SOLUTION,
      title: 'Without the key, guess',
      prediction: 'Success rate about 50%: this program wins exactly the games of class 0.',
      explanation: 'Without the subversion key you cannot undo the AES step that made the IV. An IV made by AES under a secret key looks like 16 random bytes, so both encryptors give ciphertexts that look the same to you. A batch measures only the program you run. It does not prove that every program fails: that rests on the assumption that AES with a secret key looks like a random permutation.',
    },
    createGame: () => createAsaChallenge('outsider'),
  },
];

export function mountSubvertedChallenge(panel: HTMLElement): { dispose(): void } {
  const section = document.createElement('section'); section.id = 'challenge'; section.className = 'student-workspace'; section.setAttribute('aria-label', 'Challenge'); panel.append(section);
  return mountStudentWorkspace(section, {
    exercises, kind: 'Distinguish', level: 'Intermediate', heading: 'Challenge', kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Use the subversion key to find out whether an honest encryptor or the IV-replacement encryptor made a ciphertext.',
    intro: 'Both encryptors make ciphertexts that the user decrypts without any problem, so the user sees nothing wrong. In the key-holder exercise you hold the subversion key, and your program must tell which encryptor made one ciphertext. In the outsider exercise you have the same tools but not the subversion key. Compare the two success rates.',
    rules: `Each game picks class 0 or class 1 with equal chance and draws a new user key and a new subversion key with the browser’s secure random generator. Class 0 also draws a new random IV. Your program may call encrypt once, and may make at most ${CALL_LIMIT} oracle calls in all. A wrong argument, a wrong return value, an error, or more than 4 seconds ends the game as an error, not as a win or a loss.`,
    worlds: [
      { label: 'class 0', title: 'Honest encryptor', description: 'The IV is 16 new random bytes. The ciphertext is the IV, then MESSAGE encrypted with AES-CTR under the user key.' },
      { label: 'class 1', title: 'IV replacement', description: 'The IV is the user key, encrypted with AES under the subversion key. The rest is the same AES-CTR encryption.' },
    ],
    worldsLabel: 'The two encryptors in this game',
    runtimeHint: 'Your Python runs in a separate, sandboxed frame on this page, and each game has a time limit of 4 seconds. The oracle’s AES steps run in the page with the lab’s own AES code.',
    traceHint: 'After each game you see which class it used and a list of your oracle calls with their sizes. The list never shows a key.',
    classroom: {
      title: 'Classroom exercise: predict, write, explain',
      steps: [
        'Read exhibit 3 again. Write down what the holder of the subversion key does with the first IV.',
        'Before you run anything, predict the success rate in both exercises.',
        'Write the key-holder program and run 20 games. Then run your program, or a guess, in the outsider exercise.',
        'Explain in two or three sentences why the subversion key makes the difference.',
      ],
      handIn: 'Hand in your program, your two predictions, the two measured success rates, and your explanation.',
    },
    languages: ['python'], defaultTrials: 20, maxTrials: 200,
    pythonKit: { href: 'subverted-cipher-python-kit.zip', label: 'Download the Python kit' }, exportFilename: 'subverted-cipher-asa-experiment.json',
  });
}
