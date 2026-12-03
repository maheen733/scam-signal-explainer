import { analyze, segments } from './analyze.js';
import { CATEGORIES } from './rules.js';

const EXAMPLES = {
  parcel:
    'DHL: Your parcel could not be delivered. Pay the 1.99 EUR customs fee within 24 hours or it will be returned: http://dhl-paket.top/track',
  bank:
    'Sparkasse Sicherheitsabteilung: Ihr Konto wurde vorübergehend gesperrt. Bitte bestätigen Sie umgehend Ihre Zugangsdaten und TAN unter https://sparkasse-verify.net/login',
  family:
    "Hi Mum, my phone is broken, this is my new number. Can you pay an urgent bill for me today? Please don't tell Dad.",
  legit:
    'Hi Maheen, the seminar on Thursday moves to room US-C 109. See you there!',
};

const $ = (sel) => document.querySelector(sel);
const input = $('#message');
const output = $('#highlighted');
const summary = $('#summary');
const list = $('#signals');
const toggles = $('#toggles');

const LEVEL_TEXT = {
  low: 'Few or no warning signs found.',
  medium: 'Some warning signs found. Check the details below before you react.',
  high: 'Several warning signs found. Treat this message as a likely scam.',
};

function buildToggles() {
  for (const [id, cat] of Object.entries(CATEGORIES)) {
    const label = document.createElement('label');
    label.className = `toggle cat-${id}`;
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = true;
    box.value = id;
    box.addEventListener('change', render);
    label.append(box, ` ${cat.label}`);
    toggles.append(label);
  }
}

function disabledCategories() {
  return [...toggles.querySelectorAll('input:not(:checked)')].map((b) => b.value);
}

function render() {
  const text = input.value;
  const result = analyze(text, { disabledCategories: disabledCategories() });

  output.replaceChildren();
  for (const seg of segments(text, result.signals)) {
    if (seg.categories.length === 0) {
      output.append(document.createTextNode(seg.text));
    } else {
      const mark = document.createElement('mark');
      mark.className = `cat-${seg.categories[0]}`;
      mark.textContent = seg.text;
      mark.title = seg.categories.map((c) => CATEGORIES[c].label).join(', ');
      output.append(mark);
    }
  }

  if (!text.trim()) {
    summary.className = 'summary';
    summary.textContent = 'Paste a message to see its warning signs.';
    list.replaceChildren();
    return;
  }

  summary.className = `summary level-${result.level}`;
  summary.textContent = `${LEVEL_TEXT[result.level]} (${result.categories.length} technique${
    result.categories.length === 1 ? '' : 's'
  } detected)`;

  list.replaceChildren();
  const byCategory = new Map();
  for (const s of result.signals) {
    if (!byCategory.has(s.category)) byCategory.set(s.category, []);
    byCategory.get(s.category).push(s);
  }
  for (const [cat, items] of byCategory) {
    const li = document.createElement('li');
    li.className = `signal cat-${cat}`;
    const h = document.createElement('h3');
    h.textContent = CATEGORIES[cat].label;
    const p = document.createElement('p');
    const reasons = [...new Set(items.map((s) => s.reason))];
    p.textContent = reasons.join(' ');
    const found = document.createElement('p');
    found.className = 'found';
    found.textContent = `Found: ${[...new Set(items.map((s) => `"${s.match}"`))].join(', ')}`;
    li.append(h, p, found);
    list.append(li);
  }
}

buildToggles();
input.addEventListener('input', render);
document.querySelectorAll('[data-example]').forEach((btn) =>
  btn.addEventListener('click', () => {
    input.value = EXAMPLES[btn.dataset.example];
    render();
  }),
);
render();
