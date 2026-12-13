# Scam Signal Explainer

An explainable, privacy-friendly tool that highlights common scam and phishing techniques in a message and explains each one in plain language. It works for **English and German** messages and runs entirely in the browser.

![Screenshot: a German bank-phishing SMS with highlighted warning signs](docs/screenshot.png)

## Why

Most anti-phishing tools give a verdict ("spam" / "not spam") without saying why. That does not help people recognise the next scam on their own. This project explores a different interaction design from usable-security research:

- **Explain, don't decide.** Each highlighted phrase is linked to the persuasion technique behind it (time pressure, authority, unusual payment, request for credentials, reward, threat, secrecy, deceptive link) and a short, actionable explanation.
- **User control.** People can switch signal categories on and off to see how each one affects the result.
- **Privacy by design.** No server, no tracking, no network requests. The message never leaves the device.
- **Honest uncertainty.** The result is phrased as "warning signs found", never as a guarantee, and the page says so.

## What it detects

| Category | Examples of matched phrases |
| --- | --- |
| Time pressure | "within 24 hours", "immediately", "umgehend", "letzte Mahnung" |
| Claims to be an authority | bank / parcel / government names, "Sicherheitsabteilung", "Zoll" |
| Unusual payment request | gift cards, crypto, "customs fee", "Bearbeitungsgebühr", Paysafecard |
| Asks for personal or login data | password, PIN, TAN, "verify your account", "Zugangsdaten" |
| Too good to be true | "you have won", "claim your refund", "Gewinnspiel" |
| Threat or fear | "your account has been suspended", "gesperrt", "Inkasso" |
| Secrecy / channel switch | "don't tell", "Hi Mum, new number", "schreib mir auf WhatsApp" |
| Suspicious link | look-alike domains (`paypa1.com`), brand name in a foreign domain (`paypal.com.secure-login.net`), raw IP addresses, the "@" trick (`sparkasse.de@login-check.example`), punycode, URL shorteners, frequently abused endings (`.top`, `.xyz`) |

### Scoring

Each category counts **once** (repeating "urgent" ten times does not raise the score). Categories are weighted: credentials, payment and link signals = 3; threat, urgency, reward and secrecy = 2; authority = 1 (legitimate messages mention brands too). A total of 3 or more is "medium", 6 or more is "high".

## Run it

No build step and no dependencies.

```bash
python3 -m http.server 8000   # then open http://localhost:8000
```

Opening `index.html` directly from the file system does not work in most browsers because it uses ES modules.

## Tests

The detection logic (`src/analyze.js`, `src/rules.js`) is covered by unit tests using Node's built-in test runner (Node 18+):

```bash
npm test
```

Tests cover true positives (parcel-fee, German bank phishing, "Hi Mum" scam), false-positive checks (ordinary messages, the word "fine" in everyday speech, official domains), look-alike domain detection and the highlighting logic. GitHub Actions runs them on every push.

## Project structure

```
index.html          page structure, accessible labels, live result region
styles.css          light/dark theme, category colours (always paired with a text label)
src/rules.js        categories, explanations and EN/DE patterns
src/analyze.js      matching, link inspection, scoring, highlight segments
src/app.js          UI: rendering, examples, category toggles
test/               unit tests (node:test)
```

## Limitations

- Rule-based keyword matching: it misses scams written without typical phrases and can flag legitimate messages that use them. It is a learning aid, not a filter.
- Domain checks use a small list of frequently impersonated brands and a simplified "last two labels" rule, which is wrong for domains like `example.co.uk`.
- No user study has been run yet. A possible next step is a small think-aloud study comparing explanation-based feedback with a plain verdict, measuring whether participants spot new scam messages more reliably afterwards.

## License

MIT
