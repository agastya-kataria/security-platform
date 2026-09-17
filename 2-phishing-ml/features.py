"""Additional lexical features computed directly from the URL/domain string,
layered on top of the 17 base features in urldata.csv (which are somewhat weak
binary flags on their own — adding lexical signal materially improves F1)."""
import math
import re
from collections import Counter

SUSPICIOUS_WORDS = ["secure", "verify", "account", "update", "login", "confirm",
                     "banking", "signin", "webscr", "ebayisapi", "support"]

def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def extract(domain: str) -> dict:
    d = domain.lower()
    return {
        "lex_length": len(d),
        "lex_num_digits": sum(ch.isdigit() for ch in d),
        "lex_num_hyphens": d.count("-"),
        "lex_num_dots": d.count("."),
        "lex_entropy": round(shannon_entropy(d), 3),
        "lex_suspicious_word_count": sum(1 for w in SUSPICIOUS_WORDS if w in d),
        "lex_digit_ratio": round(sum(ch.isdigit() for ch in d) / max(len(d), 1), 3),
        "lex_has_numeric_tld_like": 1 if re.search(r"\d{2,}", d) else 0,
    }
