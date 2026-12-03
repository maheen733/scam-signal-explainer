// Scam signal rules.
//
// Each rule describes ONE persuasion or deception technique that is common in
// phishing and scam messages. Rules are deliberately transparent: every match
// can be shown to the user together with a plain-language explanation, so the
// tool explains *why* something looks suspicious instead of giving a verdict.
//
// Patterns cover English and German, because many people in Germany receive
// scam messages in both languages.

export const CATEGORIES = {
  urgency: {
    label: 'Time pressure',
    explanation:
      'Scammers create urgency so you act before you think. Real organisations rarely demand action within minutes or hours.',
  },
  authority: {
    label: 'Claims to be an authority',
    explanation:
      'The message presents itself as a bank, parcel service, police or government office. Check by contacting the organisation through its official website or app, not through this message.',
  },
  payment: {
    label: 'Unusual payment request',
    explanation:
      'Gift cards, crypto, wire transfers to private accounts or "processing fees" are hard to trace and almost never requested by legitimate organisations.',
  },
  credentials: {
    label: 'Asks for personal or login data',
    explanation:
      'Banks and services never ask for your PIN, TAN, password or full card number by message.',
  },
  reward: {
    label: 'Too good to be true',
    explanation:
      'Unexpected prizes, refunds or job offers with high pay for little work are classic bait.',
  },
  threat: {
    label: 'Threat or fear',
    explanation:
      'Threats of account closure, fines or legal action are used to scare you into reacting quickly.',
  },
  secrecy: {
    label: 'Asks for secrecy or a new channel',
    explanation:
      'Requests to keep things secret, or to move the conversation to WhatsApp/Telegram, help scammers avoid detection.',
  },
  link: {
    label: 'Suspicious link',
    explanation:
      'The link hides or imitates its real destination. Type the official address yourself instead of clicking.',
  },
};

// Keyword rules. `pattern` is a case-insensitive regular expression.
export const KEYWORD_RULES = [
  // Urgency
  { category: 'urgency', lang: 'en', pattern: /\b(urgent(ly)?|immediately|right away|as soon as possible|asap)\b/i },
  { category: 'urgency', lang: 'en', pattern: /\bwithin (the next )?\d+ ?(minutes?|hours?|h|days?)\b/i },
  { category: 'urgency', lang: 'en', pattern: /\b(today only|last chance|final (notice|reminder|warning)|expires? (today|soon))\b/i },
  { category: 'urgency', lang: 'de', pattern: /\b(dringend|sofort|umgehend|unverzüglich|schnellstmöglich)\b/i },
  { category: 'urgency', lang: 'de', pattern: /\binnerhalb (von )?\d+ ?(minuten|stunden|std\.?|tagen?)\b/i },
  { category: 'urgency', lang: 'de', pattern: /\b(letzte (chance|mahnung|warnung|erinnerung)|nur heute|läuft heute ab)\b/i },

  // Authority
  { category: 'authority', lang: 'en', pattern: /\b(your bank|security (team|department)|customs|tax office|police|government|court)\b/i },
  { category: 'authority', lang: 'de', pattern: /\b(ihre bank|sicherheitsabteilung|zoll(amt)?|finanzamt|polizei|bundesamt|gericht|staatsanwaltschaft)\b/i },
  { category: 'authority', lang: 'any', pattern: /\b(dhl|dpd|hermes|ups|fedex|paypal|amazon|sparkasse|volksbank|deutsche bank|commerzbank|ing|n26|microsoft|apple)\b/i },

  // Payment
  { category: 'payment', lang: 'en', pattern: /\b(gift ?cards?|itunes card|google play card|steam card|bitcoin|crypto(currency)?|usdt|western union|moneygram)\b/i },
  { category: 'payment', lang: 'en', pattern: /\b(processing|customs|delivery|release|unlock) fee\b/i },
  { category: 'payment', lang: 'de', pattern: /\b(gutschein(karte|code)?s?|paysafecard|guthabenkarte|bitcoin|krypto(währung)?)\b/i },
  { category: 'payment', lang: 'de', pattern: /\b(bearbeitungs|zoll|liefer|freischaltungs)gebühr\b/i },

  // Credentials
  { category: 'credentials', lang: 'en', pattern: /\b(password|passcode|pin|one[- ]time (code|password)|otp|verification code|card number|cvv|cvc|login details)\b/i },
  { category: 'credentials', lang: 'en', pattern: /\b(verify|confirm|update) (your )?(account|identity|details|information)\b/i },
  { category: 'credentials', lang: 'de', pattern: /\b(passwort|kennwort|pin|tan|bestätigungscode|kartennummer|prüfnummer|zugangsdaten)\b/i },
  { category: 'credentials', lang: 'de', pattern: /\b(konto|identität|daten) (verifizieren|bestätigen|aktualisieren)\b/i },

  // Reward
  { category: 'reward', lang: 'en', pattern: /\b(you('ve| have)? won|winner|prize|lottery|free (gift|iphone)|claim your (reward|refund|prize))\b/i },
  { category: 'reward', lang: 'en', pattern: /\b(earn|make) \S*\d+\S* (per|a) (day|hour|week)\b/i },
  { category: 'reward', lang: 'de', pattern: /\b(sie haben gewonnen|gewinner|gewinnspiel|rückerstattung|gratis|geschenkt)\b/i },
  { category: 'reward', lang: 'de', pattern: /\bverdienen sie \S*\d+\S* (pro|am) (tag|stunde|woche)\b/i },

  // Threat
  { category: 'threat', lang: 'en', pattern: /\b(account|card)s? (is |are |will be |has been |have been )?(temporarily |permanently )?(suspended|blocked|locked|deactivated|closed)\b/i },
  { category: 'threat', lang: 'en', pattern: /\b(legal action|arrest warrant|penalty|be fined|debt collect(ion|or))\b/i },
  { category: 'threat', lang: 'de', pattern: /\b(gesperrt|blockiert|deaktiviert|gekündigt|rechtliche schritte|haftbefehl|strafe|bußgeld|inkasso)\b/i },

  // Secrecy / channel switch
  { category: 'secrecy', lang: 'en', pattern: /\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not share this)\b/i },
  { category: 'secrecy', lang: 'en', pattern: /\b(contact|message|text) me on (whatsapp|telegram|signal)\b/i },
  { category: 'secrecy', lang: 'de', pattern: /\b(sagen sie niemandem|vertraulich behandeln|nicht weitererzählen)\b/i },
  { category: 'secrecy', lang: 'de', pattern: /\b(schreib(en sie)? mir (auf|bei|über) (whatsapp|telegram|signal)|neue nummer)\b/i },
  { category: 'secrecy', lang: 'en', pattern: /\b(hi mum|hi mom|hi dad|new number|my phone (broke|is broken))\b/i },
  { category: 'secrecy', lang: 'de', pattern: /\b(hallo mama|hallo papa|mein handy ist kaputt)\b/i },
];

// Brands that are frequently impersonated. Used for look-alike domain checks.
export const PROTECTED_DOMAINS = [
  'paypal.com', 'paypal.de', 'amazon.com', 'amazon.de', 'dhl.de', 'dhl.com', 'dpd.de',
  'hermesworld.com', 'ups.com', 'sparkasse.de', 'volksbank.de', 'deutsche-bank.de',
  'commerzbank.de', 'ing.de', 'n26.com', 'microsoft.com', 'apple.com', 'google.com',
  'netflix.com', 'ebay.de', 'elster.de',
];

export const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 't.ly',
];

// Top-level domains often abused in scam campaigns. Not suspicious on their own,
// so they get a lower weight than look-alike domains.
export const RISKY_TLDS = ['zip', 'mov', 'xyz', 'top', 'click', 'icu', 'buzz', 'rest', 'cam'];
