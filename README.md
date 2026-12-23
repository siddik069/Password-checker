# 🛡️ PassGuard v2.0

**A password strength lab for your terminal.** Hidden input, a matrix-style console, an entropy and crack-time engine, pattern detection, secure generators, batch file audits and an opt-in breach check. Standard library only, no installs.

```
╭─ PASSGUARD · ANALYSIS ───────────────────────────────────────────────╮
│ STRENGTH  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━───────────────   71% │
│ [ MEDIUM ]  Steel Door                                         5 / 7 │
├─ ENTROPY · CRACK-TIME ESTIMATE ──────────────────────────────────────┤
│ ENTROPY  42.1 bits  FAIR                       raw 72 · −30 patterns │
│ Online · throttled   100/s  ━━━━━━━━━━                   743 years   │
│ Offline · slow hash  10K/s  ━━━━━━━━━─                     7 years   │
│ Offline · GPU rig    10B/s  ━━────────                   4 minutes   │
├─ PATTERN SCAN ───────────────────────────────────────────────────────┤
│ MAP  ●●●●●●●●●●●        ▸ Dictionary word   6 chars · pos 1-6        │
╰─ ◆ private · never stored · never sent ──────────────────────────────╯
```

> Replace this block with your own screenshot: `docs/demo.png`.

## ⚠️ Legal and ethical note

Test only passwords you own or have **written permission** to assess. Scanning or attacking systems you do not own is **illegal**. PassGuard runs on your own machine. Its only network feature is the opt-in `--breach` check, and it never sends your password. Use sample passwords for demos, never real ones.

## ✨ Features

| Area | What you get |
|---|---|
| **Week 1 rules** | Length points, lowercase / uppercase / digit / symbol checks, Weak / Medium / Strong, one tip per missing rule, common-password list |
| **Console** | Interactive shell with a matrix-rain intro, boot log, themes and commands (`check`, `gen`, `phrase`, `batch`, `breach`, `theme`, `demo`) |
| **Entropy + crack time** | Pattern-adjusted entropy estimate and time-to-crack for 3 attack scenarios |
| **Pattern scan** | Keyboard walks, sequences, repeats, years, dictionary words (with `@`-for-`a` style swaps), plus a per-character map |
| **Generators** | Secure random passwords and passphrases (`secrets`), with a designed-entropy readout |
| **Batch audit** | Check a file of passwords: ratings, reuse, common ones, JSON / CSV export without the passwords |
| **Breach check** | Opt-in Have I Been Pwned lookup using k-anonymity |
| **Themes** | `matrix`, `cyber`, `amber`, `ice` |
| **Scripting** | `--json`, `--stdin`, `--plain`, exit codes |

## 🚀 Setup

```bash
git clone https://github.com/siddik069/Password-checker.git
cd Password-checker
chmod +x passguard.py
python -m venv venv
python3 passguard.py
                      # Windows: venv\Scripts\activate
```

Needs Python 3.9+ (tested on 3.11, 3.12 and 3.13). No packages to install. Use a dark terminal at least **80 columns** wide with a monospace font (Cascadia Code, JetBrains Mono, Menlo).

## 🧪 Usage

```bash
python passguard.py                  # interactive console (best for video)
python passguard.py --demo           # animated run with 4 sample passwords
python passguard.py --check          # check one password (hidden prompt)
python passguard.py --gen 24         # secure random password
python passguard.py --phrase 5       # secure passphrase
python passguard.py --file pw.txt --export report.csv   # audit a file
python passguard.py --check --breach # also check known breaches
```

### Console commands

| Command | What it does |
|---|---|
| `check` or `1` | Analyze a password (hidden input) |
| `gen [len] [nosym] [easy]` | Random password |
| `phrase [words]` | Random passphrase |
| `batch <file>` | Audit a file of passwords |
| `breach` | Toggle the breach lookup |
| `theme [name]` | Switch theme |
| `demo` | Animated sample run |
| `reveal`, `compact`, `copy` | Show pattern fragments, shorter cards, copy the last generated secret |

### Options

| Option | Meaning |
|---|---|
| `-c, --check` | Check one password and exit |
| `--stdin` | Read one password from stdin (scripts) |
| `--gen [LEN]`, `--phrase [WORDS]` | Generate a secret. Add `--no-symbols`, `--easy`, `--sep`, `--copy`, `--plain` |
| `--file PATH`, `--export PATH` | Batch audit, optional `.json` / `.csv` report |
| `--breach` | Opt-in breach lookup |
| `--reveal` | Show matched fragments (this reveals parts of the password) |
| `--theme NAME`, `--compact` | Appearance |
| `--json` | Machine-readable output (never includes the password) |
| `--no-intro`, `--fast`, `--no-color` | Skip the rain, skip all animation, disable colors |

**Exit codes** for one-shot checks: `0` Strong, `1` Medium, `2` Weak, `3` input error. Example:

```bash
echo 'Summer2024' | python passguard.py --stdin --json
```

## 🧮 How scoring works

| Rule | Points |
|---|---|
| Length 8-11 / 12-15 / 16+ | 1 / 2 / 3 |
| Lowercase, uppercase, digit, symbol | 1 each |

Total **0-3 = Weak**, **4-5 = Medium**, **6-7 = Strong**. A password under 8 characters, or one in `common.txt`, is always Weak. With `--breach`, a password found in breaches is Weak too.

The entropy and crack-time panels are **separate estimates**. They start from the character pool and length, then deduct bits for predictable patterns. `Summer2024` scores Medium on the rules but only about 16 bits of real strength, which is why both views are shown.

## 🔒 Privacy design

- Input is read with `getpass`, so it is never echoed.
- Never printed, logged or written to a file. Results and exports contain only scores and pattern positions.
- Pattern fragments are hidden unless you pass `--reveal`.
- Offline by default. `--breach` sends only the first 5 characters of a SHA-1 hash (k-anonymity), never the password.
- Generated secrets use Python's `secrets` module.

## ✅ Tests

```bash
pip install pytest
python -m pytest -q
```

## ⚠️ Limitations

- Crack times are rough estimates for comparison, not guarantees. Real speeds depend on the hash used.
- The entropy model assumes random characters, so it is generous to long human-made phrases unless words are recognized.
- `common.txt` is a small starter list. For better coverage, replace it with a larger public list (one password per line).
- The breach check needs internet access and the public Have I Been Pwned range API.

## 🗺️ Roadmap

- [x] **Week 1:** strength rules, tips, hidden input
- [x] Entropy, patterns, generators, batch audit, themes
- [ ] **Week 2:** more pattern coverage, expanded pytest suite
- [ ] **Week 3:** polished breach-check workflow
- [ ] **Week 4:** web UI
