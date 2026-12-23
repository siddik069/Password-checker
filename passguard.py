#!/usr/bin/env python3
"""PassGuard v2.0 - a password strength lab for your terminal.

Runs on your own machine. Passwords are read with getpass (hidden), are never
printed (unless you ask for fragments with --reveal), logged, or saved. The only
network feature is the OPT-IN breach check (--breach), which sends just the
first 5 characters of a SHA-1 hash (k-anonymity), never the password.

Week 1 scoring (unchanged):
  length : 0-3 points  (8+ = 1, 12+ = 2, 16+ = 3)
  lower / upper / digit / symbol : 1 point each
  total  : 0-3 Weak, 4-5 Medium, 6-7 Strong
  under 8 characters is always Weak; a common password is Weak immediately

Extras: entropy + crack-time estimate, pattern scan (keyboard walks, sequences,
repeats, years, dictionary words incl. leet-speak), password / passphrase
generators, batch file audit, themes, interactive console.

Standard library only. Exit codes (one-shot checks): 0 Strong, 1 Medium, 2 Weak.
"""

import argparse
import atexit
import csv
import getpass
import hashlib
import json
import math
import os
import platform
import random
import re
import secrets
import shutil
import string
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata
import urllib.error
import urllib.request

VERSION = "2.0"
MAX_SCORE = 7
HERE = os.path.dirname(os.path.abspath(__file__))
COMMON_FILE = os.path.join(HERE, "common.txt")
SESSION_ID = "{:04X}-{:03X}".format(random.randrange(0x10000), random.randrange(0x1000))
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.<>?/~"
AMBIGUOUS = set("Il1O0o")

PERSONAS = {
    0: "Paper Lock", 1: "Cardboard Door", 2: "Screen Door", 3: "Garden Gate",
    4: "Wooden Door", 5: "Steel Door", 6: "Bank Vault", 7: "Fortress",
}

FACTS = [
    "Length beats cleverness: every extra character multiplies an attacker's work.",
    "Never reuse a password. One breach would open every account that shares it.",
    "A password manager lets you use a different random password everywhere.",
    "Turn on two-factor authentication: a stolen password alone is no longer enough.",
    "Swapping a for @ or o for 0 is the first trick attackers try. It adds little.",
    "A passphrase of 5+ random words is often stronger and easier to remember.",
    "Attackers try common words, keyboard walks and years long before random guesses.",
    "Fast hashes (MD5, SHA-1) let a GPU rig test billions of guesses per second.",
]

BANNER = r"""
  ____               ____                     _
 |  _ \ __ _ ___ ___/ ___|_   _  __ _ _ __ __| |
 | |_) / _` / __/ __| |  _| | | |/ _` | '__/ _` |
 |  __/ (_| \__ \__ \ |_| | |_| | (_| | | | (_| |
 |_|   \__,_|___/___/\____|\__,_|\__,_|_|  \__,_|
"""

# --------------------------------------------------------------------------
# Word lists (dictionary-word detection + passphrase generator)
# --------------------------------------------------------------------------
_BASE_WORDS = """
password welcome admin administrator login letmein qwerty dragon monkey shadow master sunshine
princess football baseball basketball soccer hockey iloveyou superman batman spiderman pokemon
starwars whatever freedom computer internet michael jennifer jessica daniel hunter ranger thomas
robert charlie summer winter spring autumn flower hello secret killer cookie banana purple yellow
golden cheese chocolate butterfly rainbow friday monday london cricket bangladesh dhaka
""".split()

_PHRASE_WORDS = """
anchor apple arrow atlas bacon badge baker bamboo banjo barrel basil beach beacon berry bicycle
birch bishop blanket blossom bonus border bottle branch bridge bronze bubble bucket butter cabin
cactus camel candle canyon carbon carpet castle cedar cellar chalk cherry chimney circle citrus
clover cobalt comet copper coral cotton crater crystal curtain cypress dagger dancer desert
diamond dinner dolphin donkey drizzle eagle ember engine falcon feather ferry fiddle flame flint
forest fossil fountain galaxy garden garlic geyser ginger glacier goblet granite gravel grove
guitar hammer harbor harvest hazel helmet heron hickory honey horizon island ivory jacket jaguar
jasmine jungle kettle kitten ladder lagoon lantern laurel lemon lizard lobster magnet mango maple
marble meadow melon mirror mitten monsoon mosaic mountain muffin nectar needle nickel noodle
novel oasis ocean olive onion orange orchid otter oyster paddle palace panda pantry parrot pebble
pepper pickle pigeon pillow pirate planet pocket poppy potato prairie pulse pumpkin puzzle quartz
rabbit radar raven ribbon river rocket saddle safari salmon sandal saturn scarf shovel signal
silver sketch spider spruce square squirrel stable sundial sunset table tablet tango teapot
thunder ticket timber tomato topaz tractor trumpet tulip tunnel turtle umbrella valley velvet
violin volcano walnut wander whale willow window wizard yogurt zebra zephyr harp hawk iris jade
kiwi koala lava lotus lynx mint moss nest opal pearl quill reed sage tide vine wolf yarn zinc
coast cliff ridge bolt cider dune fern gust haze inlet lilac moat nova pine quest tundra wharf
""".split()

PHRASE_WORDS = sorted({w for w in _PHRASE_WORDS
                       if len(w) >= 4 and not any(b in w for b in _BASE_WORDS)})
DICTIONARY = sorted({w for w in (_BASE_WORDS + PHRASE_WORDS) if len(w) >= 4})

_LEET = {"@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "0": "o",
         "$": "s", "5": "s", "7": "t", "+": "t", "!": "i"}
LEET_I = str.maketrans({**_LEET, "1": "i"})
LEET_L = str.maketrans({**_LEET, "1": "l"})
KEY_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "!@#$%^&*()"]
KEY_ROWS = KEY_ROWS + [r[::-1] for r in KEY_ROWS]

# --------------------------------------------------------------------------
# Themes + color engine (standard library only)
# --------------------------------------------------------------------------
WEAK = (255, 99, 99)
MEDIUM = (255, 196, 61)
STRONG = (46, 213, 155)
INK = (12, 14, 20)

THEMES = {
    "matrix": dict(c1=(0, 255, 120), c2=(0, 170, 90), border=(0, 125, 70),
                   title=(130, 255, 180), dim=(80, 140, 100), text=(210, 255, 224),
                   track=(18, 52, 34)),
    "cyber": dict(c1=(92, 205, 255), c2=(190, 120, 255), border=(84, 92, 130),
                  title=(92, 205, 255), dim=(120, 130, 160), text=(226, 232, 240),
                  track=(52, 58, 78)),
    "amber": dict(c1=(255, 176, 0), c2=(255, 112, 24), border=(160, 100, 12),
                  title=(255, 206, 90), dim=(150, 108, 46), text=(255, 228, 176),
                  track=(66, 44, 12)),
    "ice": dict(c1=(190, 232, 255), c2=(124, 152, 255), border=(92, 112, 152),
                title=(206, 238, 255), dim=(116, 130, 158), text=(238, 245, 255),
                track=(42, 52, 74)),
}
THEME = dict(THEMES["matrix"])

RESET = "\033[0m"
ANSI_RE = re.compile(r"\033\[[0-9;?]*[A-Za-z]")
_COLOR = False
_TRUECOLOR = False


def set_theme(name):
    THEME.clear()
    THEME.update(THEMES[name])


def setup_color(disabled):
    """Decide whether (and how richly) to color the output."""
    global _COLOR, _TRUECOLOR
    if disabled or os.environ.get("NO_COLOR"):
        _COLOR = False
    elif os.environ.get("FORCE_COLOR"):
        _COLOR = True
    else:
        _COLOR = sys.stdout.isatty()
    _TRUECOLOR = (os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")
                  or bool(os.environ.get("WT_SESSION")))
    if _COLOR and os.name == "nt":
        os.system("")  # enables ANSI escape codes in the Windows console


def _to256(rgb):
    r, g, b = (round(v / 255 * 5) for v in rgb)
    return 16 + 36 * r + 6 * g + b


def _fg(rgb):
    if _TRUECOLOR:
        return "\033[38;2;{};{};{}m".format(*rgb)
    return f"\033[38;5;{_to256(rgb)}m"


def _bg(rgb):
    if _TRUECOLOR:
        return "\033[48;2;{};{};{}m".format(*rgb)
    return f"\033[48;5;{_to256(rgb)}m"


def paint(text, color=None, bold=False, on=None):
    if not _COLOR or text == "":
        return text
    prefix = ""
    if bold:
        prefix += "\033[1m"
    if on:
        prefix += _bg(on)
    if color:
        prefix += _fg(color)
    return f"{prefix}{text}{RESET}"


def lerp(a, b, t):
    t = max(0.0, min(1.0, t))
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def ramp(t):
    """Red -> amber -> green."""
    if t < 0.5:
        return lerp(WEAK, MEDIUM, t / 0.5)
    return lerp(MEDIUM, STRONG, (t - 0.5) / 0.5)


def vlen(s):
    """Visible length (ignores color codes)."""
    return len(ANSI_RE.sub("", s))


def rating_color(rating):
    return {"Weak": WEAK, "Medium": MEDIUM, "Strong": STRONG}[rating]


def hide_cursor():
    if _COLOR and sys.stdout.isatty():
        sys.stdout.write("\033[?25l")
        sys.stdout.flush()


def show_cursor():
    if sys.stdout.isatty():
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


def clear_screen():
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


# --------------------------------------------------------------------------
# Week 1 rules: one small function per rule
# --------------------------------------------------------------------------
def check_length(pw):
    """Return 0-3 points based on length."""
    n = len(pw)
    if n >= 16:
        return 3
    if n >= 12:
        return 2
    if n >= 8:
        return 1
    return 0


def has_lower(pw):
    # caseless scripts (e.g. Bengali) count as lowercase letters
    return any(c.islower() or (c.isalpha() and not c.isupper()) for c in pw)


def has_upper(pw):
    return any(c.isupper() for c in pw)


def has_digit(pw):
    return any(c.isdigit() for c in pw)


def has_symbol(pw):
    # punctuation, spaces, etc. Letters, digits and combining marks (like the
    # Bengali vowel signs) are not symbols.
    return any(unicodedata.category(c)[0] not in "LNM" for c in pw)


def load_common(path=COMMON_FILE):
    """Load the common-password list (empty set if the file is missing)."""
    try:
        with open(path, encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except OSError:
        return set()


def rating_for(score):
    if score <= 3:
        return "Weak"
    if score <= 5:
        return "Medium"
    return "Strong"


# --------------------------------------------------------------------------
# Pattern engine + entropy model
# --------------------------------------------------------------------------
PATTERN_INFO = {
    "repeat": ("Repeated characters", "Avoid repeating the same character (aaa, 111)."),
    "block": ("Repeated block", "Avoid repeating a chunk of characters (abab, 123123)."),
    "sequence": ("Sequence", "Avoid runs like abc, 123 or 987."),
    "keyboard": ("Keyboard walk", "Avoid keyboard patterns like qwerty or asdf."),
    "year": ("Year / date", "Avoid years and dates; they are guessed first."),
    "word": ("Dictionary word", "Avoid dictionary words, even with swaps like @ for a."),
}


def _lower(pw):
    """str.lower() that never changes the length."""
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in pw)


def charset_pool(pw):
    pool = 0
    if any("a" <= c <= "z" for c in pw):
        pool += 26
    if any("A" <= c <= "Z" for c in pw):
        pool += 26
    if any("0" <= c <= "9" for c in pw):
        pool += 10
    if any(c.isascii() and not c.isalnum() for c in pw):
        pool += 33
    if any(not c.isascii() for c in pw):
        pool += 100
    return max(pool, 1)


def find_patterns(pw):
    """Return candidate pattern spans: dicts with start, end, kind, leet."""
    n = len(pw)
    low = _lower(pw)
    spans = []

    for m in re.finditer(r"(.)\1{2,}", pw, flags=re.I | re.S):
        spans.append(dict(start=m.start(), end=m.end(), kind="repeat", leet=False))

    for m in re.finditer(r"(.{2,4}?)\1+", pw, flags=re.I | re.S):
        spans.append(dict(start=m.start(), end=m.end(), kind="block", leet=False,
                          unit=len(m.group(1)), reps=len(m.group(0)) // len(m.group(1))))

    i = 0
    while i < n - 2:
        d = ord(low[i + 1]) - ord(low[i])
        if d in (1, -1) and low[i].isalnum() and low[i + 1].isalnum():
            j = i + 1
            while j + 1 < n and low[j + 1].isalnum() and ord(low[j + 1]) - ord(low[j]) == d:
                j += 1
            if j - i + 1 >= 3:
                spans.append(dict(start=i, end=j + 1, kind="sequence", leet=False))
            i = j
        else:
            i += 1

    i = 0
    while i < n - 3:
        best = 0
        for k in range(min(n - i, 10), 3, -1):
            frag = low[i:i + k]
            if any(frag in row for row in KEY_ROWS):
                best = k
                break
        if best:
            spans.append(dict(start=i, end=i + best, kind="keyboard", leet=False))
            i += best
        else:
            i += 1

    for m in re.finditer(r"(?<!\d)(?:19|20)\d{2}(?!\d)", pw):
        spans.append(dict(start=m.start(), end=m.end(), kind="year", leet=False))

    if n >= 4:
        for table in (LEET_I, LEET_L):
            norm = low.translate(table)
            for w in DICTIONARY:
                at = norm.find(w)
                while at != -1:
                    spans.append(dict(start=at, end=at + len(w), kind="word",
                                      leet=low[at:at + len(w)] != w))
                    at = norm.find(w, at + 1)
    return spans


def _span_bits(span, pw, per):
    """Estimated bits needed to guess this span with the pattern known."""
    length = span["end"] - span["start"]
    kind = span["kind"]
    if kind == "repeat":
        return per + math.log2(length)
    if kind == "block":
        return span["unit"] * per + math.log2(span["reps"]) + 1
    if kind == "sequence":
        return per + 1 + math.log2(length)
    if kind == "keyboard":
        return per + 2 + math.log2(length)
    if kind == "year":
        return 7.0
    frag = pw[span["start"]:span["end"]]
    bits = math.log2(len(DICTIONARY))
    if any(c.isupper() for c in frag):
        bits += 1
    if span["leet"]:
        bits += 2
    return bits


def estimate_entropy(pw, spans, pool):
    """Return (raw_bits, effective_bits, chosen_spans)."""
    per = math.log2(pool)
    raw = len(pw) * per
    ranked = []
    for s in spans:
        bits = _span_bits(s, pw, per)
        saving = (s["end"] - s["start"]) * per - bits
        if saving > 0:
            ranked.append((saving, bits, s))
    ranked.sort(key=lambda t: -t[0])
    used, chosen, saved = set(), [], 0.0
    for saving, bits, s in ranked:
        cells = set(range(s["start"], s["end"]))
        if cells & used:
            continue
        used |= cells
        chosen.append(s)
        saved += saving
    chosen.sort(key=lambda s: s["start"])
    return raw, max(raw - saved, 0.0), chosen


SCENARIOS = [
    ("Online · throttled", 1e2, "100/s"),
    ("Offline · slow hash", 1e4, "10K/s"),
    ("Offline · GPU rig", 1e10, "10B/s"),
]


def crack_seconds(bits, rate):
    """Average time to guess: half the search space."""
    return (2.0 ** max(min(bits, 1000) - 1, 0)) / rate


def human_time(s):
    def plural(x, word):
        n = round(x)
        return f"{n:,} {word}{'' if n == 1 else 's'}"
    if s < 1:
        return "instantly"
    if s < 60:
        return plural(s, "second")
    m = s / 60
    if m < 60:
        return plural(m, "minute")
    h = m / 60
    if h < 24:
        return plural(h, "hour")
    d = h / 24
    if d < 31:
        return plural(d, "day")
    if d < 365:
        return plural(d / 30.44, "month")
    y = d / 365.25
    if y < 1e6:
        return plural(y, "year")
    if y < 1e9:
        return f"{y / 1e6:,.0f} million years"
    if y < 1.4e10:
        return f"{y / 1e9:,.0f} billion years"
    return "> age of universe"


def crack_table(bits):
    rows = []
    for name, rate, label in SCENARIOS:
        secs = crack_seconds(bits, rate)
        rows.append({"scenario": name, "rate": label, "seconds": secs,
                     "human": human_time(secs)})
    return rows


def entropy_label(bits):
    if bits < 28:
        return "VERY WEAK"
    if bits < 36:
        return "WEAK"
    if bits < 60:
        return "FAIR"
    if bits < 100:
        return "STRONG"
    return "EXCELLENT"


def analyze(pw, common=None, reveal=False):
    """Score a password. The returned dict never contains the password.

    With reveal=True, pattern findings also carry the matched fragment.
    """
    length_pts = check_length(pw)
    lower, upper = has_lower(pw), has_upper(pw)
    digit, symbol = has_digit(pw), has_symbol(pw)
    score = length_pts + lower + upper + digit + symbol
    is_common = bool(common) and pw.lower() in common

    pool = charset_pool(pw)
    raw, eff, chosen = estimate_entropy(pw, find_patterns(pw), pool)
    if is_common:
        eff = min(eff, 10.0)
    patterns = []
    for s in chosen:
        label, _ = PATTERN_INFO[s["kind"]]
        patterns.append({
            "kind": s["kind"], "label": label, "start": s["start"], "end": s["end"],
            "length": s["end"] - s["start"],
            "fragment": pw[s["start"]:s["end"]] if reveal else None,
        })

    if is_common:
        rating, persona = "Weak", PERSONAS[0]
    elif len(pw) < 8:
        rating, persona = "Weak", PERSONAS[min(score, 3)]
    else:
        rating, persona = rating_for(score), PERSONAS[score]

    res = {
        "score": score, "max_score": MAX_SCORE, "rating": rating, "persona": persona,
        "common": is_common, "compromised": is_common, "breach": None,
        "length": len(pw), "length_points": length_pts, "lower": lower, "upper": upper,
        "digit": digit, "symbol": symbol, "pool": pool,
        "entropy_raw": raw, "entropy": eff, "patterns": patterns,
        "crack": crack_table(eff), "tips": [],
    }
    res["tips"] = build_tips(res)
    return res


def build_tips(res):
    tips = []
    if res["common"]:
        tips.append("This is one of the most common passwords. Never use it.")
    if res["breach"] and res["breach"] > 0:
        tips.append(f"Seen {res['breach']:,} times in data breaches. "
                    "Never use it anywhere, and change it where you did.")
    if res["length_points"] < 3:
        tips.append(f"Make it longer: aim for 16+ characters (yours is {res['length']}).")
    if not res["lower"]:
        tips.append("Add at least one lowercase letter.")
    if not res["upper"]:
        tips.append("Add at least one uppercase letter.")
    if not res["digit"]:
        tips.append("Add at least one digit.")
    if not res["symbol"]:
        tips.append("Add at least one symbol (e.g. ! @ # $).")
    for kind in dict.fromkeys(p["kind"] for p in res["patterns"]):
        tips.append(PATTERN_INFO[kind][1])
    if res["rating"] == "Strong" and res["patterns"] and res["entropy"] < 60:
        tips.append("Rated Strong by the rules, but predictable patterns cut its "
                    f"real-world strength to about {res['entropy']:.0f} bits.")
    return tips


def apply_breach(res, count):
    """Attach a breach-lookup result (count, 0, or -1 when the lookup failed)."""
    res["breach"] = count
    if count and count > 0:
        res["compromised"] = True
        res["rating"], res["persona"] = "Weak", "Compromised"
        res["entropy"] = min(res["entropy"], 10.0)
        res["crack"] = crack_table(res["entropy"])
    res["tips"] = build_tips(res)


def shown_score(res):
    return 0 if res["compromised"] else res["score"]


# --------------------------------------------------------------------------
# Optional breach check (k-anonymity, opt-in)
# --------------------------------------------------------------------------
def breach_count(pw, timeout=6):
    """Times this password appears in known breaches (Have I Been Pwned).

    Only the first 5 hex characters of the SHA-1 hash leave this machine.
    (SHA-1 is required by that API; it is not used to protect anything here.)
    Returns -1 if the lookup could not be completed.
    """
    digest = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        "https://api.pwnedpasswords.com/range/" + prefix,
        headers={"User-Agent": "PassGuard-edu", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
    except Exception:
        return -1
    for line in body.splitlines():
        h, _, n = line.partition(":")
        if h.strip().upper() == suffix:
            try:
                return int(n.strip())
            except ValueError:
                return -1
    return 0


# --------------------------------------------------------------------------
# Generators (cryptographically secure: secrets module)
# --------------------------------------------------------------------------
def generate_password(length=20, symbols=True, easy=False):
    length = max(8, min(int(length), 128))
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append(SYMBOL_CHARS)
    if easy:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    chars = [secrets.choice(p) for p in pools]
    everything = "".join(pools)
    chars += [secrets.choice(everything) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars), length * math.log2(len(everything))


def generate_passphrase(words=5, sep="-", number=True):
    words = max(3, min(int(words), 12))
    picks = [secrets.choice(PHRASE_WORDS).capitalize() for _ in range(words)]
    phrase = sep.join(picks)
    bits = words * math.log2(len(PHRASE_WORDS))
    if number:
        phrase += sep + str(secrets.randbelow(100))
        bits += math.log2(100)
    return phrase, bits


def copy_to_clipboard(text):
    for cmd in (["pbcopy"], ["clip"], ["wl-copy"],
                ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), check=True, timeout=3)
                return True
            except (subprocess.SubprocessError, OSError):
                continue
    return False


# --------------------------------------------------------------------------
# Rendering primitives
# --------------------------------------------------------------------------
SCRAMBLE = "▓▒░#$%&@01<>/\\|=+*"


def card_width():
    cols = shutil.get_terminal_size((100, 30)).columns
    return max(62, min(72, cols - 2))  # cards are designed for terminals 64+ columns wide


def pad(s, n):
    return s + " " * max(0, n - vlen(s))


def two_col(left, right, inner):
    return left + " " * max(1, inner - vlen(left) - vlen(right)) + right


def fit(s, n):
    return s if len(s) <= n else s[:max(0, n - 1)] + "…"


def scr(text, progress):
    """Scramble text; characters resolve left to right as progress goes 0 -> 1."""
    if progress >= 1:
        return text
    cut = int(len(text) * progress)
    return "".join(c if (i < cut or c == " ") else random.choice(SCRAMBLE)
                   for i, c in enumerate(text))


def meter(fraction, width):
    """Gradient strength bar: filled part follows red -> amber -> green."""
    filled = round(fraction * width)
    cells = []
    for i in range(width):
        if i < filled:
            cells.append(paint("━", ramp(i / max(1, width - 1))))
        else:
            cells.append(paint("━", THEME["track"]) if _COLOR else "─")
    return "".join(cells)


def solid_bar(fraction, width, color):
    """Single-color bar (used where the color means a category, not a level)."""
    filled = round(fraction * width)
    empty = paint("━", THEME["track"]) if _COLOR else "─"
    return "".join(paint("━", color) if i < filled else empty for i in range(width))


def badge(text, color):
    if _COLOR:
        return paint(f"  {text}  ", INK, bold=True, on=color)
    return f"[ {text} ]"


def gradient_text(text, c1, c2, bold=False):
    n = max(1, len(text) - 1)
    return "".join(c if c == " " else paint(c, lerp(c1, c2, i / n), bold=bold)
                   for i, c in enumerate(text))


def card(sections, width, footer=""):
    """Rounded bordered card. sections = [(title, [lines...]), ...]"""
    inner = width - 4
    border, ttl = THEME["border"], THEME["title"]

    def edge(left, right, title):
        if not title:
            return paint(left + "─" * (width - 2) + right, border)
        text = f" {title} "
        return (paint(left + "─", border) + paint(text, ttl, bold=True)
                + paint("─" * (width - 3 - len(text)) + right, border))

    def row(content):
        return paint("│", border) + " " + pad(content, inner) + " " + paint("│", border)

    out = []
    for i, (title, lines) in enumerate(sections):
        out.append(edge("╭" if i == 0 else "├", "╮" if i == 0 else "┤", title))
        out.extend(row(line) for line in lines)
    foot = f" {footer} " if footer else ""
    out.append(paint("╰─", border) + paint(foot, THEME["dim"])
               + paint("─" * (width - 3 - len(foot)) + "╯", border))
    return out


def wrap_lines(text, width, first="", rest="", color=None):
    parts = textwrap.wrap(text, width=width - 2) or [""]
    return [(first if i == 0 else rest) + (paint(p, color) if color else p)
            for i, p in enumerate(parts)]


def banner_lines(width):
    rows = BANNER.strip("\n").split("\n")
    longest = max(len(r) for r in rows)
    left = " " * max(0, (width - longest) // 2)
    out = []
    for i, row in enumerate(rows):
        row = row.ljust(longest)
        colored = "".join(
            c if c == " " else paint(
                c, lerp(THEME["c1"], THEME["c2"], 0.8 * x / longest + 0.2 * i / (len(rows) - 1)),
                bold=True)
            for x, c in enumerate(row))
        out.append(left + colored)
    tagline = f"Password Strength Lab   ·   v{VERSION}"
    out.append("")
    out.append(" " * max(0, (width - len(tagline)) // 2) + paint(tagline, THEME["dim"]))
    return out


def hud_line(state, width):
    net = "K-ANON ONLY" if state.get("breach") else "OFFLINE"
    left = (paint("◢ ", THEME["c1"], bold=True)
            + paint(f"SESSION {SESSION_ID}", THEME["title"], bold=True))
    right = paint(f"NET {net}  ·  {time.strftime('%H:%M:%S')}", THEME["dim"])
    return two_col(left, right, width)


def divider(width):
    return gradient_text("━" * width, THEME["c1"], THEME["c2"])


# --------------------------------------------------------------------------
# Result card
# --------------------------------------------------------------------------
VERDICT_ROW = 4  # index of the verdict line inside render_card() output


def crack_row(row, inner):
    """One crack-time line: scenario, rate, gradient bar, human-readable time."""
    t = max(0.0, min(1.0, (math.log10(max(row["seconds"], 0.1)) + 1) / 12))
    rate = row["rate"]
    left = (f"{row['scenario']:<20}" + paint(f"{rate:>6}", THEME["dim"]) + "  " + meter(t, 10))
    return two_col(left, paint(row["human"], ramp(t), bold=True), inner)


def rule_row(mark, name, detail, points, inner):
    left = f"{mark} {name:<10}{detail}"
    right = paint(f"+{points}", STRONG if points else THEME["dim"], bold=bool(points))
    return two_col(left, right, inner)


def render_card(res, width, progress=1.0, compact=False):
    inner = width - 4
    dim, text = THEME["dim"], THEME["text"]
    color = rating_color(res["rating"])
    shown = shown_score(res)
    fraction = shown / MAX_SCORE

    bar_w = inner - 16
    pct = f"{round(fraction * 100):>3}%"
    meter_row = (f"{paint('STRENGTH', dim, bold=True)}  {meter(fraction, bar_w)}  "
                 f"{paint(pct, color, bold=True)}")
    verdict = two_col(
        badge(scr(res["rating"].upper(), progress), color) + "  "
        + paint(scr(res["persona"], progress), text, bold=True),
        paint(f"{shown} / {MAX_SCORE}", text, bold=True), inner)
    head = ["", meter_row, "", verdict, ""]

    ok, bad = paint("✓", STRONG, bold=True), paint("✗", WEAK, bold=True)
    part = paint("◐", MEDIUM, bold=True)
    lp = res["length_points"]
    pips = "".join(paint("●", STRONG) if i < lp else paint("○", dim) for i in range(3))
    rules = [
        rule_row(ok if lp == 3 else part if lp else bad, "Length",
                 f"{pips}  {paint(str(res['length']) + ' chars', dim)}", lp, inner),
        rule_row(ok if res["lower"] else bad, "Lowercase", paint("a-z", dim),
                 int(res["lower"]), inner),
        rule_row(ok if res["upper"] else bad, "Uppercase", paint("A-Z", dim),
                 int(res["upper"]), inner),
        rule_row(ok if res["digit"] else bad, "Digit", paint("0-9", dim),
                 int(res["digit"]), inner),
        rule_row(ok if res["symbol"] else bad, "Symbol", paint("! @ # $ %", dim),
                 int(res["symbol"]), inner),
    ]
    if res["common"]:
        rules += ["", badge("COMMON", WEAK) + " "
                  + paint("Found in the common-password list", WEAK)]

    sections = [("PASSGUARD · ANALYSIS", head), ("RULE CHECK", rules)]

    if not compact:
        bits = res["entropy"]
        top = two_col(
            paint("ENTROPY", dim, bold=True) + "  " + paint(f"{bits:.1f} bits", text, bold=True)
            + "  " + paint(entropy_label(bits), ramp(min(bits, 100) / 100), bold=True),
            paint(f"raw {res['entropy_raw']:.0f} · −{res['entropy_raw'] - bits:.0f} patterns", dim),
            inner)
        ent = [top, ""]
        for row in res["crack"]:
            ent.append(crack_row(row, inner))
        sections.append(("ENTROPY · CRACK-TIME ESTIMATE", ent))

        cap = inner - 12
        covered = set()
        for p in res["patterns"]:
            covered.update(range(p["start"], p["end"]))
        n = res["length"]
        shown_n = min(n, cap)
        dots = "".join(paint("●", WEAK if i in covered else STRONG) for i in range(shown_n))
        if n > shown_n:
            dots += paint(" …", dim)
        pat = [f"{paint('MAP', dim, bold=True)}  {dots}",
               "     " + paint("●", STRONG) + paint(" unpredictable   ", dim)
               + paint("●", WEAK) + paint(" pattern", dim), ""]
        if res["patterns"]:
            for p in res["patterns"][:5]:
                detail = f"{p['length']} chars · pos {p['start'] + 1}-{p['end']}"
                line = (paint("▸ ", MEDIUM, bold=True) + paint(f"{p['label']:<20}", text)
                        + paint(detail, dim))
                room = inner - (2 + 20 + len(detail) + 4)  # 2 spaces + 2 quotes
                if p.get("fragment") and room >= 3:
                    line += paint(f"  '{fit(p['fragment'], min(14, room))}'", MEDIUM)
                pat.append(line)
            if len(res["patterns"]) > 5:
                pat.append(paint(f"  +{len(res['patterns']) - 5} more", dim))
        else:
            pat.append(paint("✓ ", STRONG, bold=True) + paint("No predictable patterns found", STRONG))
        sections.append(("PATTERN SCAN", pat))

        if res["breach"] is not None:
            b = res["breach"]
            if b < 0:
                lines = [paint("! ", MEDIUM, bold=True)
                         + paint("Lookup failed (offline?). Result unknown.", MEDIUM)]
            elif b == 0:
                lines = [paint("✓ ", STRONG, bold=True)
                         + paint("Not found in known data breaches", STRONG)]
            else:
                lines = [paint("✗ ", WEAK, bold=True)
                         + paint(f"Seen {b:,} times in data breaches", WEAK, bold=True)]
            lines.append(paint("k-anonymity: only a 5-char hash prefix was sent", dim))
            sections.append(("BREACH CHECK", lines))

    if res["tips"]:
        tip_lines = []
        for t in res["tips"]:
            tip_lines += wrap_lines(t, inner, first=paint("→ ", MEDIUM, bold=True), rest="  ")
        sections.append(("HOW TO IMPROVE", tip_lines))
    else:
        sections.append(("ALL CLEAR", [paint("✓ ", STRONG, bold=True)
                                       + paint("No tips needed. Excellent password!", STRONG)]))
    return card(sections, width, footer="◆ private · never stored · never sent")


def render_secret_card(kind, secret, bits, res, width, note=""):
    """Card for a generated password / passphrase."""
    inner = width - 4
    dim, text = THEME["dim"], THEME["text"]
    color = rating_color(res["rating"])
    body = ["", paint(secret, THEME["c1"], bold=True) if len(secret) <= inner else
            paint("(shown below the card)", dim), ""]
    stats = [
        two_col(paint("RATING", dim, bold=True) + "   " + badge(res["rating"].upper(), color),
                paint(f"{res['score']} / {MAX_SCORE}", text, bold=True), inner),
        two_col(paint("LENGTH", dim, bold=True) + "   " + paint(f"{len(secret)} chars", text),
                paint(note, dim), inner),
        two_col(paint("ENTROPY", dim, bold=True) + "  "
                + paint(f"{bits:.0f} bits", text, bold=True) + "  "
                + paint(entropy_label(bits), ramp(min(bits, 100) / 100), bold=True),
                paint("designed", dim), inner),
        "",
    ]
    for row in crack_table(bits):
        stats.append(crack_row(row, inner))
    return card([(f"GENERATED · {kind}", body), ("STRENGTH", stats)], width,
                footer="◆ made with secrets · os.urandom")


def render_summary(rows, width):
    inner = width - 4
    lines = [""]
    for sample, res in rows:
        c = rating_color(res["rating"])
        left = f"{fit(sample, 27):<28}  {meter(shown_score(res) / MAX_SCORE, 10)}"
        mid = paint(f"{res['entropy']:>5.0f} bits", THEME["dim"])
        lines.append(two_col(left + "  " + mid, paint(res["rating"].upper(), c, bold=True), inner))
    lines.append("")
    return card([("DEMO SUMMARY", lines)], width, footer="sample passwords only")


# --------------------------------------------------------------------------
# Animation helpers (real terminals only)
# --------------------------------------------------------------------------
def show(lines, animate, delay=0.012):
    for line in lines:
        print("  " + line)
        if animate:
            sys.stdout.flush()
            time.sleep(delay)


def matrix_rain(state, frames=34, delay=0.045):
    cols = shutil.get_terminal_size((100, 30)).columns
    rows = max(8, shutil.get_terminal_size((100, 30)).lines - 1)
    glyphs = string.ascii_letters + string.digits + "@#$%&*+=<>/\\|{}[]"
    shades = [_fg(lerp(THEME["c1"], (0, 14, 8), k / 10)) for k in range(11)]
    head_fg = _fg((226, 255, 236))
    active = [random.random() < 0.55 for _ in range(cols)]
    heads = [random.randint(-rows, 0) for _ in range(cols)]
    speeds = [random.choice((1, 1, 2)) for _ in range(cols)]
    trails = [random.randint(5, 13) for _ in range(cols)]
    hide_cursor()
    try:
        sys.stdout.write("\033[2J")
        for _ in range(frames):
            out = ["\033[H"]
            for y in range(rows):
                row = []
                for x in range(cols):
                    d = heads[x] - y
                    if active[x] and 0 <= d < trails[x]:
                        ch = random.choice(glyphs)
                        row.append((head_fg if d == 0 else shades[min(10, d * 10 // trails[x])])
                                   + ch + RESET)
                    else:
                        row.append(" ")
                out.append("".join(row))
            sys.stdout.write("\n".join(out))
            sys.stdout.flush()
            for x in range(cols):
                heads[x] += speeds[x]
                if heads[x] - trails[x] > rows:
                    heads[x] = random.randint(-8, 0)
            time.sleep(delay)
    finally:
        sys.stdout.write("\033[2J\033[H")
        show_cursor()


def boot_sequence(state, animate):
    breach_on = state["breach"]
    items = [
        ("OK", STRONG, "Runtime", f"Python {platform.python_version()} · {platform.system()}"),
        ("OK" if state["common"] else "WARN", STRONG if state["common"] else MEDIUM,
         "Common list", f"{len(state['common'])} entries" if state["common"]
         else "common.txt not found"),
        ("OK", STRONG, "Entropy model", "charset pool · pattern-adjusted"),
        ("OK", STRONG, "Pattern engine", "keyboard · sequence · repeat · year · words"),
        ("OK", STRONG, "Secure RNG", "secrets / os.urandom"),
        ("ON" if breach_on else "OFF", MEDIUM if breach_on else THEME["dim"],
         "Breach lookup", "k-anonymity, 5-char hash prefix only" if breach_on
         else "disabled (opt-in with --breach)"),
        ("OK", STRONG, "Data policy", "never stored · never logged · never printed"),
    ]
    for status, color, label, detail in items:
        print("  " + paint("[", THEME["dim"]) + paint(f"{status:^5}", color, bold=True)
              + paint("]", THEME["dim"]) + " " + paint(f"{label:<16}", THEME["text"], bold=True)
              + paint(detail, THEME["dim"]))
        if animate:
            sys.stdout.flush()
            time.sleep(0.09)
    print("  " + paint("▸ SYSTEM READY", THEME["c1"], bold=True))


def full_intro(state):
    animate, width = state["animate"], state["width"]
    if animate and state["intro"] and _COLOR:
        matrix_rain(state)
    elif animate:
        clear_screen()
    print()
    show(banner_lines(width), animate, delay=0.04)
    print()
    show([divider(width), hud_line(state, width), divider(width)], animate)
    print()
    boot_sequence(state, animate)
    print()


def slim_header(state):
    width = state["width"]
    print()
    show([hud_line(state, width), divider(width)], False)


SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def scan_log(res, state, pw):
    """Animated module log. Each line reports a real result."""
    c1, dim, text = THEME["c1"], THEME["dim"], THEME["text"]
    printed = 0
    classes = sum((res["lower"], res["upper"], res["digit"], res["symbol"]))
    npat = len(res["patterns"])

    def line(label, status, color, detail):
        dots = "." * max(2, 26 - len(label))
        return (f"  {paint('▸', c1, bold=True)} {paint(label, text)} {paint(dots, dim)} "
                f"{paint('[', dim)}{paint(status.center(9), color, bold=True)}{paint(']', dim)}"
                f"  {paint(detail, dim)}")

    def spin(label, frames=4):
        for i in range(frames):
            sys.stdout.write("\r\033[K  " + paint(SPINNER[i % len(SPINNER)], c1, bold=True)
                             + " " + paint(label + "…", dim))
            sys.stdout.flush()
            time.sleep(0.06)

    steps = [
        ("length analysis", "OK", STRONG, f"{res['length']} chars"),
        ("character classes", "OK", STRONG, f"{classes}/4 present"),
        ("common-password list", "HIT" if res["common"] else "CLEAR",
         WEAK if res["common"] else STRONG, f"{len(state['common'])} entries"),
        ("pattern engine", f"{npat} FOUND" if npat else "CLEAR",
         MEDIUM if npat else STRONG, ""),
        ("entropy model", "OK", STRONG, f"{res['entropy']:.1f} bits"),
    ]
    for label, status, color, detail in steps:
        spin(label)
        sys.stdout.write("\r\033[K" + line(label, status, color, detail) + "\n")
        printed += 1
    if state["breach"] and pw is not None:
        box = {}
        worker = threading.Thread(target=lambda: box.update(n=breach_count(pw)), daemon=True)
        worker.start()
        i = 0
        while worker.is_alive():
            sys.stdout.write("\r\033[K  " + paint(SPINNER[i % len(SPINNER)], c1, bold=True)
                             + " " + paint("breach lookup (k-anonymity)…", dim))
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1
        n = box.get("n", -1)
        apply_breach(res, n)
        status, color = (("OFFLINE", MEDIUM) if n < 0 else
                         ("CLEAR", STRONG) if n == 0 else ("PWNED", WEAK))
        sys.stdout.write("\r\033[K" + line("breach lookup", status, color,
                                           "" if n <= 0 else f"{n:,} hits") + "\n")
        printed += 1
    time.sleep(0.3)
    sys.stdout.write(f"\033[{printed}F\033[J")
    sys.stdout.flush()


def show_card(res, state):
    width, animate, compact = state["width"], state["animate"], state["compact"]
    final = render_card(res, width, 1.0, compact)
    for idx, line in enumerate(final):
        if animate and idx == VERDICT_ROW:
            for step in range(11):
                frame = render_card(res, width, step / 10, compact)[VERDICT_ROW]
                sys.stdout.write("\r\033[K  " + frame)
                sys.stdout.flush()
                time.sleep(0.045)
            sys.stdout.write("\n")
        else:
            print("  " + line)
            if animate:
                sys.stdout.flush()
                time.sleep(0.012)


def fact_line(state):
    if state["compact"]:
        return
    print()
    for i, ln in enumerate(textwrap.wrap(random.choice(FACTS), state["width"] - 4)):
        print("  " + paint(("◇ Did you know? " if i == 0 else "  ") + ln, THEME["dim"]))


def run_analysis(pw, state):
    """Analyze, optionally look up breaches, render. Returns the result."""
    res = analyze(pw, state["common"], reveal=state["reveal"])
    if state["animate"] and _COLOR:
        scan_log(res, state, pw)
    elif state["breach"]:
        apply_breach(res, breach_count(pw))
    print()
    show_card(res, state)
    fact_line(state)
    print()
    return res


def exit_code_for(res):
    return {"Strong": 0, "Medium": 1, "Weak": 2}[res["rating"]]


def json_view(res):
    return {
        "score": res["score"], "max_score": res["max_score"], "rating": res["rating"],
        "persona": res["persona"], "common": res["common"], "compromised": res["compromised"],
        "breach": res["breach"], "length": res["length"],
        "entropy_bits": round(res["entropy"], 1), "entropy_raw_bits": round(res["entropy_raw"], 1),
        "patterns": [{k: p[k] for k in ("kind", "start", "end")} for p in res["patterns"]],
        "crack": [{"scenario": c["scenario"], "seconds": c["seconds"], "human": c["human"]}
                  for c in res["crack"]],
        "tips": res["tips"],
    }


# --------------------------------------------------------------------------
# Modes: generate, audit, demo
# --------------------------------------------------------------------------
def cmd_generate(state, kind, length=20, symbols=True, easy=False, words=5, copy=False,
                 plain=False, sep="-"):
    if kind == "password":
        secret, bits = generate_password(length, symbols, easy)
        note = "full random"
    else:
        secret, bits = generate_passphrase(words, sep)
        note = f"{max(3, min(int(words), 12))} words + number"
    if plain:
        print(secret)
        return secret
    res = analyze(secret, state["common"])
    print()
    inner = state["width"] - 4
    show(render_secret_card(kind.upper(), secret, bits, res, state["width"], note),
         state["animate"])
    if len(secret) > inner:
        print("\n  " + paint(secret, THEME["c1"], bold=True))
    if copy:
        ok = copy_to_clipboard(secret)
        print("\n  " + (paint("✓ Copied to clipboard. Clear it when you have saved it.", STRONG)
                        if ok else paint("! No clipboard tool found; copy it manually.", MEDIUM)))
    print()
    return secret


def flags_for(res, reused):
    out = []
    if res["breach"] and res["breach"] > 0:
        out.append("PWNED")
    if res["common"]:
        out.append("COMMON")
    if res["patterns"]:
        out.append("PATTERN")
    if reused:
        out.append("REUSED")
    return out


def audit_file(path, state, export=None, as_json=False):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip("\r\n") for ln in f]
    except OSError as e:
        print(f"  {paint('✗', WEAK, bold=True)} Cannot read {path}: {e.strerror}")
        return 3
    entries = [(i, ln) for i, ln in enumerate(lines, 1) if ln][:200000]
    if not entries:
        print("  No passwords found in that file.")
        return 3

    digests, results = [], []
    do_breach = state["breach"] and len(entries) <= 200
    if state["breach"] and not do_breach:
        print("  " + paint("! Breach lookup skipped: files over 200 lines are not looked up.", MEDIUM))
    cache = {}
    for n, (lineno, pw) in enumerate(entries):
        res = analyze(pw, state["common"])
        digest = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        if do_breach:
            if digest not in cache:
                cache[digest] = breach_count(pw)
                time.sleep(0.1)
            apply_breach(res, cache[digest])
        res["line"] = lineno
        digests.append(digest)
        results.append(res)
        if state["animate"] and n % 50 == 0:
            sys.stdout.write(f"\r  {paint('scanning', THEME['dim'])} "
                             f"{paint(f'{n + 1}/{len(entries)}', THEME['c1'], bold=True)}")
            sys.stdout.flush()
    if state["animate"]:
        sys.stdout.write("\r\033[K")
    counts = {}
    for d in digests:
        counts[d] = counts.get(d, 0) + 1
    for res, d in zip(results, digests):
        res["reused"] = counts[d] > 1
        res["flags"] = flags_for(res, res["reused"])

    if export:
        rows = [{"line": r["line"], "length": r["length"], "score": r["score"],
                 "rating": r["rating"], "entropy_bits": round(r["entropy"], 1),
                 "flags": ";".join(r["flags"]), "patterns": ";".join(p["kind"] for p in r["patterns"])}
                for r in results]
        try:
            with open(export, "w", encoding="utf-8", newline="") as f:
                if export.lower().endswith(".csv"):
                    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                    w.writeheader()
                    w.writerows(rows)
                else:
                    json.dump(rows, f, indent=2)
        except OSError as e:
            print(f"  {paint('✗', WEAK, bold=True)} Cannot write {export}: {e.strerror}")

    if as_json:
        print(json.dumps([{"line": r["line"], "length": r["length"], "rating": r["rating"],
                           "score": r["score"], "entropy_bits": round(r["entropy"], 1),
                           "flags": r["flags"]} for r in results], indent=2))
        return 0

    width, inner = state["width"], state["width"] - 4
    dim, text = THEME["dim"], THEME["text"]
    total = len(results)
    by = {k: sum(1 for r in results if r["rating"] == k) for k in ("Weak", "Medium", "Strong")}
    summary = [""]
    for k in ("Weak", "Medium", "Strong"):
        frac = by[k] / total
        left = (paint(f"{k.upper():<8}", rating_color(k), bold=True) + " "
                + solid_bar(frac, inner - 26, rating_color(k)))
        summary.append(two_col(left, paint(f"{by[k]:>5}  {frac * 100:>5.1f}%", text), inner))
    avg = sum(r["entropy"] for r in results) / total
    reused = sum(1 for r in results if r["reused"])
    common = sum(1 for r in results if r["common"])
    pats = sum(1 for r in results if r["patterns"])
    summary += ["", two_col(paint("PASSWORDS", dim, bold=True) + f"  {total}",
                            paint("AVG ENTROPY", dim, bold=True) + f"  {avg:.1f} bits", inner),
                two_col(paint("REUSED", dim, bold=True) + f"  {reused}",
                        paint("COMMON", dim, bold=True) + f"  {common}   "
                        + paint("PATTERNS", dim, bold=True) + f"  {pats}", inner), ""]
    worst = sorted(results, key=lambda r: (not r["compromised"], r["score"], r["entropy"]))[:10]
    table = [paint(f"{'LINE':>6}  {'LEN':>4}  {'RATING':<8} {'BITS':>5}  FLAGS", dim, bold=True)]
    for r in worst:
        table.append(f"{r['line']:>6}  {r['length']:>4}  "
                     + paint(f"{r['rating']:<8}", rating_color(r["rating"]), bold=True)
                     + f" {r['entropy']:>5.0f}  " + paint(fit(" ".join(r["flags"]) or "-", 28), MEDIUM))
    sections = [(f"AUDIT · {fit(os.path.basename(path), 36)}", summary),
                ("WEAKEST ENTRIES" if total > 10 else "ENTRIES", table)]
    print()
    show(card(sections, width, footer="passwords are never printed"), state["animate"])
    if export:
        print("\n  " + paint(f"✓ Report written to {export} (no passwords inside)", STRONG))
    print()
    return 0 if by["Weak"] == 0 else 2


DEMO_SAMPLES = ["abc123", "Summer2024", "Qwerty!7392", "Blue-Tiger!Jumps#Over9Moons"]


def run_demo(state):
    animate, width = state["animate"], state["width"]
    rows = []
    full_intro(state)
    if animate:
        time.sleep(0.8)
    for i, sample in enumerate(DEMO_SAMPLES, 1):
        if animate:
            clear_screen()
        slim_header(state)
        print("\n  " + paint("DEMO MODE · sample passwords only, never real ones", THEME["dim"]))
        sys.stdout.write("\n  " + paint("❯", THEME["c1"], bold=True) + " "
                         + paint(f"Sample {i}/{len(DEMO_SAMPLES)}", THEME["dim"]) + "  ")
        for ch in sample:
            sys.stdout.write(paint(ch, THEME["text"], bold=True))
            sys.stdout.flush()
            if animate:
                time.sleep(0.045)
        sys.stdout.write("\n")
        if animate:
            time.sleep(0.3)
        demo_state = dict(state, reveal=True)
        res = run_analysis(sample, demo_state)
        rows.append((sample, res))
        if animate:
            time.sleep(1.8)
    if animate:
        clear_screen()
    slim_header(state)
    print()
    show(render_summary(rows, width), animate)
    print()


# --------------------------------------------------------------------------
# Interactive console
# --------------------------------------------------------------------------
def show_menu(state):
    inner = state["width"] - 4
    c1, dim, text = THEME["c1"], THEME["dim"], THEME["text"]
    items = [
        ("1", "check", "Analyze a password (hidden)"),
        ("2", "gen [len] [nosym] [easy]", "Random password"),
        ("3", "phrase [words]", "Random passphrase"),
        ("4", "batch <file>", "Audit a file of passwords"),
        ("5", "breach", "Toggle breach lookup"),
        ("6", "theme [name]", "matrix · cyber · amber · ice"),
        ("7", "demo", "Animated sample run"),
        ("", "reveal · compact · copy", "Show fragments · small view"),
        ("", "clear · help · quit", ""),
    ]
    lines = [""]
    for num, cmd, desc in items:
        lines.append(f"{paint(num or ' ', c1, bold=True)}  {paint(f'{cmd:<27}', text)}{paint(desc, dim)}")
    lines.append("")
    print()
    show(card([("COMMANDS", lines)], state["width"], footer="type a command or number"), False)
    print()


def prompt_str(state):
    flags = state["theme"] + (" · breach" if state["breach"] else "")
    return (f"  {paint('passguard', THEME['title'], bold=True)}"
            f"{paint('[' + flags + ']', THEME['dim'])} {paint('❯', THEME['c1'], bold=True)} ")


def console(state):
    full_intro(state)
    show_menu(state)
    last_secret = None
    while True:
        try:
            raw = input(prompt_str(state))
        except EOFError:
            print()
            break
        parts = raw.strip().split()
        if not parts:
            continue
        cmd, args = parts[0].lower(), [a.lower() for a in parts[1:]]
        try:
            if cmd in ("q", "quit", "exit", "0"):
                break
            elif cmd in ("1", "check", "c"):
                pw = getpass.getpass(f"  {paint('❯', THEME['c1'], bold=True)} Enter a password (hidden): ")
                if pw:
                    run_analysis(pw, state)
                    del pw
                else:
                    print("  No password entered.")
            elif cmd in ("2", "gen", "g"):
                length = next((int(a) for a in args if a.isdigit()), 20)
                last_secret = cmd_generate(state, "password", length,
                                           symbols="nosym" not in args, easy="easy" in args)
            elif cmd in ("3", "phrase", "p"):
                words = next((int(a) for a in args if a.isdigit()), 5)
                last_secret = cmd_generate(state, "passphrase", words=words)
            elif cmd in ("4", "batch", "b"):
                path = parts[1] if len(parts) > 1 else input("  File path: ").strip()
                if path:
                    audit_file(os.path.expanduser(path), state)
            elif cmd in ("5", "breach"):
                state["breach"] = not state["breach"]
                note = ("ON: only a 5-char hash prefix is sent" if state["breach"] else "OFF: fully offline")
                print("  " + paint(f"Breach lookup {note}", MEDIUM if state["breach"] else STRONG))
            elif cmd in ("6", "theme"):
                names = list(THEMES)
                nxt = args[0] if args and args[0] in THEMES else \
                    names[(names.index(state["theme"]) + 1) % len(names)]
                state["theme"] = nxt
                set_theme(nxt)
                print("  " + paint(f"Theme: {nxt}", THEME["c1"], bold=True))
            elif cmd in ("7", "demo"):
                run_demo(state)
                show_menu(state)
            elif cmd == "reveal":
                state["reveal"] = not state["reveal"]
                print("  " + paint("Pattern fragments " + ("SHOWN" if state["reveal"] else "hidden"), MEDIUM))
            elif cmd == "compact":
                state["compact"] = not state["compact"]
                print("  " + paint("Compact view " + ("on" if state["compact"] else "off"), THEME["c1"]))
            elif cmd == "copy":
                if last_secret is None:
                    print("  Nothing to copy yet. Generate one with gen or phrase.")
                else:
                    ok = copy_to_clipboard(last_secret)
                    print("  " + (paint("✓ Copied to clipboard.", STRONG) if ok
                                  else paint("! No clipboard tool found.", MEDIUM)))
            elif cmd in ("clear", "cls"):
                clear_screen()
                slim_header(state)
            elif cmd in ("h", "help", "?", "menu"):
                show_menu(state)
            else:
                print("  " + paint(f"Unknown command '{cmd}'. Type help.", MEDIUM))
        except (OSError, ValueError) as e:
            print("  " + paint(f"Error: {e}", WEAK))
    print("\n  " + paint("◆ Session closed. Nothing was stored.", THEME["dim"]) + "\n")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="passguard",
        description="PassGuard: rate a password, learn how to strengthen it, generate "
                    "strong ones, or audit a file. Run with no options for the console.",
        epilog="Exit codes for one-shot checks: 0 Strong, 1 Medium, 2 Weak, 3 input error.")
    p.add_argument("-c", "--check", action="store_true", help="check one password (hidden prompt) and exit")
    p.add_argument("--stdin", action="store_true", help="read one password from stdin (for scripts)")
    p.add_argument("--gen", nargs="?", const=20, type=int, metavar="LEN", help="generate a password (default 20)")
    p.add_argument("--phrase", nargs="?", const=5, type=int, metavar="WORDS", help="generate a passphrase (default 5 words)")
    p.add_argument("--no-symbols", action="store_true", help="--gen: letters and digits only")
    p.add_argument("--easy", action="store_true", help="--gen: avoid look-alike characters (Il1O0o)")
    p.add_argument("--sep", default="-", help="--phrase: word separator (default -)")
    p.add_argument("--copy", action="store_true", help="copy the generated secret to the clipboard")
    p.add_argument("--plain", action="store_true", help="--gen/--phrase: print only the secret (for scripts)")
    p.add_argument("--file", metavar="PATH", help="audit a file of passwords, one per line")
    p.add_argument("--export", metavar="PATH", help="--file: write a report (.json or .csv, no passwords)")
    p.add_argument("--demo", action="store_true", help="animated run with 4 SAMPLE passwords")
    p.add_argument("--breach", action="store_true", help="also check known breaches (sends a 5-char hash prefix only)")
    p.add_argument("--reveal", action="store_true", help="show matched pattern fragments (reveals parts of the password!)")
    p.add_argument("--theme", choices=list(THEMES), default="matrix", help="color theme (default matrix)")
    p.add_argument("--compact", action="store_true", help="shorter report card")
    p.add_argument("--json", action="store_true", help="machine-readable output (never includes the password)")
    p.add_argument("--loop", action="store_true", help="--check: keep asking until an empty password")
    p.add_argument("--no-intro", action="store_true", help="skip the matrix-rain intro")
    p.add_argument("--fast", action="store_true", help="no animations (good for screenshots)")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument("--version", action="version", version=f"PassGuard {VERSION}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass

    quiet = args.json or args.plain
    setup_color(args.no_color or quiet)
    set_theme(args.theme)
    atexit.register(show_cursor)
    state = {
        "theme": args.theme, "breach": args.breach, "reveal": args.reveal,
        "compact": args.compact, "intro": not args.no_intro, "common": load_common(),
        "animate": sys.stdout.isatty() and not args.fast and not quiet,
        "width": card_width(),
    }

    try:
        if args.gen is not None or args.phrase is not None:
            if not quiet:
                slim_header(state)
            kind = "password" if args.gen is not None else "passphrase"
            cmd_generate(state, kind, length=args.gen or 20, symbols=not args.no_symbols,
                         easy=args.easy, words=args.phrase or 5, copy=args.copy,
                         plain=args.plain, sep=args.sep)
            return 0
        if args.file:
            if not quiet:
                slim_header(state)
            return audit_file(os.path.expanduser(args.file), state, args.export, args.json)
        if args.demo:
            run_demo(state)
            return 0
        if args.stdin or (not args.check and not sys.stdin.isatty()):
            pw = sys.stdin.readline().rstrip("\r\n")
            if not pw:
                print("No password entered.", file=sys.stderr)
                return 3
            res = analyze(pw, state["common"], reveal=state["reveal"])
            if state["breach"]:
                apply_breach(res, breach_count(pw))
            del pw
            if args.json:
                print(json.dumps(json_view(res), ensure_ascii=False))
            else:
                slim_header(state)
                print()
                show_card(res, state)
                print()
            return exit_code_for(res)
        if args.check:
            if not quiet:
                slim_header(state)
                print("\n  " + paint("◆ Runs locally. Your password is never shown, stored or sent.",
                                     THEME["dim"]))
            code = 3
            while True:
                pw = getpass.getpass(f"\n  {paint('❯', THEME['c1'], bold=True)} Enter a password (hidden): ")
                if not pw:
                    print("  No password entered.")
                    return code
                if args.json:
                    res = analyze(pw, state["common"], reveal=False)
                    if state["breach"]:
                        apply_breach(res, breach_count(pw))
                    print(json.dumps(json_view(res), ensure_ascii=False))
                else:
                    res = run_analysis(pw, state)
                del pw
                code = exit_code_for(res)
                if not args.loop:
                    return code
        return console(state)
    except KeyboardInterrupt:
        show_cursor()
        print("\n  " + paint("◆ Session terminated.", THEME["dim"]))
        return 130


if __name__ == "__main__":
    sys.exit(main())
