import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { CHALLENGE_MESSAGE, createAsaChallenge } from './asa-challenge.js';
import { withReading } from './reading.js';

const messageLiteral = JSON.stringify(new TextDecoder().decode(CHALLENGE_MESSAGE));
export const HOLDER_STARTER = `MESSAGE = ${messageLiteral}.encode("utf-8")

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    # TODO: use the holder's operation and classify honest (0) or subverted (1).
    _ = ciphertext
    return 0
`;
export const HOLDER_SOLUTION = `MESSAGE = ${messageLiteral}.encode("utf-8")

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    opened = oracle.holder_open(ciphertext)
    return 1 if equal(opened, MESSAGE) else 0
`;
export const OUTSIDER_STARTER = `MESSAGE = ${messageLiteral}.encode("utf-8")

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    # No subversion-key operation is available in this scenario.
    _ = ciphertext
    return 0
`;

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'key-holder', label: 'Subversion-key holder',
    description: 'Use the holder’s operation on one chosen-message ciphertext and classify the encryptor.',
    inputHint: 'Every trial samples fresh AES user and subversion keys. Class zero uses a fresh random initial counter; class one replaces the first IV with the encrypted user key.',
    apiHint: 'encrypt(message) accepts the exact public 32-byte message once. holder_open(ciphertext) accepts that issued ciphertext once and returns what the holder reads after inverting the IV and decrypting under the candidate key.',
    metric: { kind: 'distinguishing', explanation: 'Success is the fraction of correct classes; signed advantage is twice that rate minus one. The known program is exact in the subverted world and misses only on a negligible accidental match in the honest world.' },
    card: withReading('challenge', {
      construction: 'Real AES-128-CTR using the lab’s independently vector-checked AES and full-width counter increment',
      game: 'Distinguish honest random-IV encryption from the paper’s first-ciphertext IV-replacement subversion.',
      budget: 'One encrypt call and one holder_open call on the exact issued ciphertext. Other inputs, repeats and post-close calls fail closed.',
      predict: 'The holder opens the chosen message exactly in the subverted world. In the honest world an accidental full-message match is negligible.',
    }),
    starter: 'async function attack(oracle) { const ciphertext = await oracle.encrypt(new TextEncoder().encode("subverted cipher known plaintext")); void ciphertext; return 0; }',
    python: { starter: HOLDER_STARTER, apiHint: 'def adversary(oracle) -> int returns 0 for honest or 1 for IV replacement.' },
    worked: { source: 'async function attack(oracle) { return 0; }', pythonSource: HOLDER_SOLUTION, title: 'Open with the holder capability and compare bytes', prediction: 'Success one minus a negligible honest-world accidental match; signed advantage correspondingly near one.', explanation: 'IV replacement makes the first IV decrypt under the subversion key to the real user key, so only that world opens the chosen plaintext.' },
    createGame: () => createAsaChallenge('key-holder'),
  },
  {
    id: 'outsider', label: 'Outsider control',
    description: 'Try to classify the same ciphertext without the subversion-key holder’s operation.',
    inputHint: 'The oracle returns only one genuine ciphertext. It does not disclose the class, user key, subversion key or holder operation.',
    apiHint: 'encrypt(message) accepts the exact public 32-byte message once. Return 0 or 1.',
    metric: { kind: 'distinguishing', explanation: 'The constant control has exact one-half success under the fair prior. This toy run does not replace the paper’s computational undetectability proof.' },
    card: withReading('challenge', {
      construction: 'The same honest and IV-replacement AES-128-CTR worlds, but without the holder capability',
      game: 'Classify one ciphertext from the outside, where both worlds produce genuine decryptable AES-CTR ciphertexts.',
      budget: 'One encrypt call on the exact public message. Other inputs, repeats and post-close calls fail closed.',
      predict: 'The supplied constant control is exactly one half under a paired fair prior; no claim of information-theoretic equality is made.',
    }),
    starter: 'async function attack(oracle) { await oracle.encrypt(new TextEncoder().encode("subverted cipher known plaintext")); return 0; }',
    python: { starter: OUTSIDER_STARTER, apiHint: 'def adversary(oracle) -> int receives no holder operation in this scenario.' },
    worked: { source: 'async function attack(oracle) { return 0; }', pythonSource: OUTSIDER_STARTER, title: 'Constant baseline control', prediction: 'Exactly one-half success under the fair prior.', explanation: 'Without the subversion key, the one-ciphertext control simply guesses. The paper’s stronger statement is computational and assumption-scoped.' },
    createGame: () => createAsaChallenge('outsider'),
  },
];

export function mountSubvertedChallenge(panel: HTMLElement): { dispose(): void } {
  const section = document.createElement('section'); section.id = 'challenge'; section.className = 'student-workspace'; section.setAttribute('aria-label', 'Challenge'); panel.append(section);
  return mountStudentWorkspace(section, {
    exercises, kind: 'Distinguish', level: 'Intermediate', heading: 'Challenge', kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Distinguish an honest AES-CTR encryptor from the IV-replacement subversion and measure the holder’s advantage.',
    intro: 'Both worlds return genuine ciphertexts that the honest receiver can decrypt. In the key-holder exercise, your program can apply the separate holder operation and test a known message; the outsider control withholds that capability. The comparison shows who can detect the replacement in this toy construction and does not claim that statistical output tests expose a production subversion.',
    rules: 'Every trial samples a fair class, fresh AES user key, fresh subversion key and fresh honest IV where applicable. The subverted class uses the lab’s existing first-ciphertext IV replacement. Invalid calls, wrong return types, exceptions and timeouts fail closed.',
    worlds: [
      { label: 'b = 0', title: 'Honest CTR$', description: 'A fresh random 128-bit initial counter prefixes the real AES-CTR ciphertext.' },
      { label: 'b = 1', title: 'IV replacement', description: 'The first IV is the user key encrypted under the separate subversion key.' },
    ],
    runtimeHint: 'The browser uses the lab’s existing AES-128 and counter-mode implementation. Python runs in a dedicated worker with an external deadline.',
    traceHint: 'The trace records public lengths and call counts only. It never stores either key, the hidden class or random IV state.',
    languages: ['python'], defaultTrials: 20, maxTrials: 200,
    pythonKit: { href: 'subverted-cipher-python-kit.zip', label: 'Download the Python kit' }, exportFilename: 'subverted-cipher-asa-experiment.json',
  });
}
