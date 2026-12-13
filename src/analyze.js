import {
  CATEGORIES,
  KEYWORD_RULES,
  PROTECTED_DOMAINS,
  URL_SHORTENERS,
  RISKY_TLDS,
} from './rules.js';

// Weight per category. Credentials and payment requests are the strongest
// signals; brand names on their own are weak, because legitimate messages
// mention brands too.
export const WEIGHTS = {
  credentials: 3,
  payment: 3,
  link: 3,
  secrecy: 2,
  threat: 2,
  urgency: 2,
  reward: 2,
  authority: 1,
};

const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"')]+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:[a-z]{2,24})\/[^\s<>"')]*)/gi;

/** Levenshtein edit distance between two strings. */
export function editDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

/** Returns the hostname of a URL-like string, or null if it cannot be parsed. */
export function hostnameOf(raw) {
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
  try {
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * True if the link hides its real destination behind an "@", as in
 * https://www.sparkasse.de@evil.example/login. Browsers treat everything
 * before the "@" as a user name and open evil.example.
 */
export function hasUserInfo(raw) {
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
  try {
    const url = new URL(withScheme);
    return url.username !== '' || url.password !== '';
  } catch {
    return false;
  }
}

/** The registrable part of a hostname, simplified to its last two labels. */
function baseDomain(host) {
  const parts = host.split('.');
  return parts.slice(-2).join('.');
}

/**
 * Checks one hostname and returns a list of reasons why it looks suspicious.
 * An empty list means no link signal was found (which is NOT a guarantee the
 * link is safe).
 */
export function inspectHost(host) {
  const reasons = [];
  if (!host) return reasons;

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    reasons.push('The link points to a raw IP address instead of a named website.');
  }
  if (host.split('.').some((label) => label.startsWith('xn--'))) {
    reasons.push('The address uses special characters (punycode) that can imitate normal letters.');
  }
  if (URL_SHORTENERS.includes(host)) {
    reasons.push('A link shortener hides where the link really leads.');
  }

  const base = baseDomain(host);
  const tld = host.split('.').pop();
  if (RISKY_TLDS.includes(tld)) {
    reasons.push(`The ending ".${tld}" is cheap to register and often used in scam campaigns.`);
  }

  if (!PROTECTED_DOMAINS.includes(base)) {
    const tokens = host.split(/[.-]/);
    for (const brand of PROTECTED_DOMAINS) {
      const brandName = brand.split('.')[0];
      const baseName = base.split('.')[0];
      // e.g. paypa1.com, amaz0n.de
      if (baseName !== brandName && brandName.length >= 5 && editDistance(baseName, brandName) === 1) {
        reasons.push(`"${base}" looks very similar to "${brand}" but is a different website.`);
        break;
      }
      // e.g. paypal.com-secure-login.net or paypal-verify.net
      if (tokens.includes(brandName) && baseName !== brandName) {
        reasons.push(`The address contains "${brandName}" but actually belongs to "${base}".`);
        break;
      }
    }
  }
  return reasons;
}

/**
 * Analyses a message and returns every signal found.
 *
 * @param {string} text  The message to analyse.
 * @param {object} [options]
 * @param {string[]} [options.disabledCategories]  Categories the user switched off.
 * @returns {{signals: Array, score: number, level: 'low'|'medium'|'high', categories: string[]}}
 */
export function analyze(text, options = {}) {
  const disabled = new Set(options.disabledCategories ?? []);
  const signals = [];

  for (const rule of KEYWORD_RULES) {
    if (disabled.has(rule.category)) continue;
    const re = new RegExp(rule.pattern.source, 'gi');
    for (const m of text.matchAll(re)) {
      signals.push({
        category: rule.category,
        start: m.index,
        end: m.index + m[0].length,
        match: m[0],
        reason: CATEGORIES[rule.category].explanation,
      });
    }
  }

  if (!disabled.has('link')) {
    for (const m of text.matchAll(URL_RE)) {
      const host = hostnameOf(m[0]);
      const reasons = inspectHost(host);
      if (hasUserInfo(m[0])) {
        reasons.unshift(`The part before "@" is only decoration: this link really opens "${host}".`);
      }
      for (const reason of reasons) {
        signals.push({
          category: 'link',
          start: m.index,
          end: m.index + m[0].length,
          match: m[0],
          reason,
        });
      }
    }
  }

  signals.sort((a, b) => a.start - b.start || b.end - a.end);

  // Score counts each category once, so repeating "urgent" ten times does not
  // inflate the result. Several different techniques together are what makes
  // a message suspicious.
  const categories = [...new Set(signals.map((s) => s.category))];
  const score = categories.reduce((sum, c) => sum + WEIGHTS[c], 0);
  const level = score >= 6 ? 'high' : score >= 3 ? 'medium' : 'low';

  return { signals, score, level, categories };
}

/**
 * Splits the text into segments for highlighting. Overlapping matches are
 * merged so each character belongs to at most one highlighted segment.
 */
export function segments(text, signals) {
  const ranges = [];
  for (const s of [...signals].sort((a, b) => a.start - b.start)) {
    const last = ranges[ranges.length - 1];
    if (last && s.start < last.end) {
      last.end = Math.max(last.end, s.end);
      last.categories.add(s.category);
    } else {
      ranges.push({ start: s.start, end: s.end, categories: new Set([s.category]) });
    }
  }
  const out = [];
  let pos = 0;
  for (const r of ranges) {
    if (r.start > pos) out.push({ text: text.slice(pos, r.start), categories: [] });
    out.push({ text: text.slice(r.start, r.end), categories: [...r.categories] });
    pos = r.end;
  }
  if (pos < text.length) out.push({ text: text.slice(pos), categories: [] });
  return out;
}
