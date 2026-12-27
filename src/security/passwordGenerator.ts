/**
 * Cryptographically secure password & passphrase generator.
 * Uses rejection sampling over crypto.getRandomValues().
 * NEVER uses Math.random().
 */
import { randomBytes } from './cryptoEngine';
import { SecurityError } from './securityTypes';

const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const NUMBERS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}:;,.?';
const AMBIGUOUS = /[O0l1I|`'"~]/g;

export interface PasswordGeneratorOptions {
  mode: 'password' | 'passphrase';
  length: number; // 4–64 for password, 3–10 words for passphrase
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  includeFavoritePhrase: boolean;
  favoritePhrase: string;
  passphraseSeparator: '-' | '_' | '.' | ' ';
  capitalizePassphrase: boolean;
  addNumberToPassphrase: boolean;
}

export const DEFAULT_GENERATOR_OPTIONS: PasswordGeneratorOptions = {
  mode: 'password',
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: false,
  includeFavoritePhrase: false,
  favoritePhrase: '',
  passphraseSeparator: '-',
  capitalizePassphrase: true,
  addNumberToPassphrase: true,
};

/** Compact curated EFF-inspired memorable word list (no offensive/ambiguous words). */
const PASSPHRASE_WORDS: readonly string[] = [
  'anchor', 'aurora', 'bamboo', 'beacon', 'breeze', 'bridge', 'canyon', 'carbon',
  'cascade', 'cedar', 'cipher', 'citadel', 'clover', 'cobalt', 'comet', 'compass',
  'copper', 'coral', 'cosmos', 'crater', 'crimson', 'crystal', 'cyclone', 'dawn',
  'delta', 'desert', 'dolphin', 'dragon', 'drift', 'echo', 'ember', 'emerald',
  'falcon', 'fjord', 'flame', 'forest', 'forge', 'fossil', 'galaxy', 'garden',
  'garnet', 'geyser', 'glacier', 'granite', 'gravity', 'grove', 'harbor', 'hawk',
  'horizon', 'indigo', 'island', 'ivory', 'jasper', 'jungle', 'kernel', 'lagoon',
  'lantern', 'lapis', 'laurel', 'legend', 'lichen', 'lotus', 'lunar', 'magnet',
  'mango', 'maple', 'marble', 'meadow', 'meteor', 'mirror', 'monarch', 'monsoon',
  'mosaic', 'nebula', 'nectar', 'nickel', 'nimbus', 'nomad', 'oasis', 'obsidian',
  'ocean', 'olive', 'onyx', 'opal', 'oracle', 'orbit', 'orchid', 'osprey',
  'oxygen', 'palace', 'panther', 'papaya', 'pebble', 'pepper', 'photon', 'pine',
  'planet', 'plasma', 'pocket', 'prism', 'pulsar', 'puzzle', 'quartz', 'quasar',
  'radar', 'raven', 'redwood', 'reef', 'relic', 'rhythm', 'ridge', 'ripple',
  'river', 'rocket', 'saffron', 'sapphire', 'saturn', 'shadow', 'shield', 'sierra',
  'signal', 'silver', 'solstice', 'sonar', 'sparrow', 'sphere', 'spiral', 'spruce',
  'starlight', 'storm', 'stream', 'summit', 'sunset', 'symbol', 'tango', 'temple',
  'terra', 'thistle', 'thunder', 'tiger', 'timber', 'topaz', 'torrent', 'tropic',
  'tundra', 'turbo', 'umber', 'utopia', 'valley', 'velvet', 'vector', 'vertex',
  'vessel', 'violet', 'voyage', 'walnut', 'whisper', 'willow', 'winter', 'wonder',
  'zenith', 'zephyr',
];

/**
 * Unbiased uniform random integer in [0, maxExclusive) using CSPRNG rejection sampling.
 */
export function secureRandomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
    throw new SecurityError('INVALID_BOUND', 'Upper bound must be a positive integer.');
  }
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % maxExclusive);
  const buf = new Uint32Array(1);
  let value: number;
  do {
    globalThis.crypto.getRandomValues(buf);
    value = buf[0];
  } while (value > limit);
  return value % maxExclusive;
}

function secureShuffle(items: string[]): string[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

function filterAmbiguous(chars: string, exclude: boolean): string {
  return exclude ? chars.replace(AMBIGUOUS, '') : chars;
}

export function generateSecurePassword(opts: PasswordGeneratorOptions): {
  value: string;
  entropyBits: number;
  strengthLabel: 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
} {
  if (opts.mode === 'passphrase') {
    const wordCount = Math.max(3, Math.min(10, opts.length));
    const chosen: string[] = [];
    if (opts.includeFavoritePhrase && opts.favoritePhrase.trim()) {
      const cleanPhrase = opts.favoritePhrase.trim().replace(/\s+/g, '');
      chosen.push(
        opts.capitalizePassphrase
          ? cleanPhrase[0].toUpperCase() + cleanPhrase.slice(1)
          : cleanPhrase
      );
    }
    while (chosen.length < wordCount) {
      let word = PASSPHRASE_WORDS[secureRandomInt(PASSPHRASE_WORDS.length)];
      if (opts.capitalizePassphrase) {
        word = word[0].toUpperCase() + word.slice(1);
      }
      chosen.push(word);
    }
    if (opts.addNumberToPassphrase) {
      const numIdx = secureRandomInt(chosen.length);
      chosen[numIdx] = `${chosen[numIdx]}${secureRandomInt(90) + 10}`;
    }
    const randomWords = Math.max(1, wordCount - (opts.includeFavoritePhrase && opts.favoritePhrase.trim() ? 1 : 0));
    const entropyBits = Math.round(
      randomWords * Math.log2(PASSPHRASE_WORDS.length) + (opts.addNumberToPassphrase ? 6.5 : 0)
    );
    return {
      value: chosen.join(opts.passphraseSeparator),
      entropyBits,
      strengthLabel:
        entropyBits >= 65 ? 'Very Strong' : entropyBits >= 50 ? 'Strong' : entropyBits >= 36 ? 'Fair' : 'Weak',
    };
  }

  // Password mode
  const pools: string[] = [];
  if (opts.uppercase) pools.push(filterAmbiguous(UPPERCASE, opts.excludeAmbiguous));
  if (opts.lowercase) pools.push(filterAmbiguous(LOWERCASE, opts.excludeAmbiguous));
  if (opts.numbers) pools.push(filterAmbiguous(NUMBERS, opts.excludeAmbiguous));
  if (opts.symbols) pools.push(filterAmbiguous(SYMBOLS, opts.excludeAmbiguous));

  const validPools = pools.filter((p) => p.length > 0);
  if (validPools.length === 0) {
    throw new SecurityError('NO_CHARSET', 'Select at least one character type.');
  }

  const allChars = validPools.join('');
  const targetLen = Math.max(4, Math.min(64, opts.length));
  const prefix =
    opts.includeFavoritePhrase && opts.favoritePhrase.trim()
      ? opts.favoritePhrase.trim().slice(0, Math.max(1, Math.min(12, targetLen - 4)))
      : '';

  const separatorChar =
    prefix && opts.symbols ? filterAmbiguous(SYMBOLS, opts.excludeAmbiguous)[secureRandomInt(Math.max(1, filterAmbiguous(SYMBOLS, opts.excludeAmbiguous).length))] ?? '#' : '';

  const remaining = Math.max(0, targetLen - prefix.length - separatorChar.length);
  const chars: string[] = [];

  // Guarantee at least one character from each selected pool when space allows
  for (const pool of validPools) {
    if (chars.length < remaining) {
      chars.push(pool[secureRandomInt(pool.length)]);
    }
  }
  while (chars.length < remaining) {
    chars.push(allChars[secureRandomInt(allChars.length)]);
  }

  const shuffledTail = secureShuffle(chars).join('');
  const finalValue = prefix ? `${prefix}${separatorChar}${shuffledTail}` : shuffledTail;

  // Estimate entropy from the randomly generated characters only (do not overcount user phrase!)
  const entropyBits = Math.round(remaining * Math.log2(allChars.length));
  const strengthLabel =
    entropyBits >= 72
      ? 'Very Strong'
      : entropyBits >= 52
        ? 'Strong'
        : entropyBits >= 36
          ? 'Fair'
          : 'Weak';

  return {
    value: finalValue,
    entropyBits,
    strengthLabel,
  };
}

/** Generate a CSPRNG random token for device/session IDs. */
export function generateRandomToken(byteLength = 16): string {
  return Array.from(randomBytes(byteLength), (b) => b.toString(16).padStart(2, '0')).join('');
}
