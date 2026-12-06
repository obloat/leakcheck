"""Shannon-entropy based detection of random-looking strings.

Real credentials are random; most other long strings in source code
(identifiers, paths, words) are not. Entropy alone is noisy, so the detector
combines it with cheap structural checks and with *context*: a string on the
same line as a secret-like name (``token``, ``secret``, ``password``...) is
held to a lower bar than one that appears out of nowhere.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import List

#: Default minimum entropy (bits per character) for a string with no
#: secret-like context. Random 32+ character base62/base64 tokens almost
#: always score above this.
DEFAULT_ENTROPY_THRESHOLD = 4.0

#: Minimum entropy for base64-like strings on a line with a secret-like name.
CONTEXT_ENTROPY_THRESHOLD = 3.5

#: Minimum entropy for hex strings. Hex is only checked when there is context:
#: bare hex strings are almost always hashes, digests or IDs.
HEX_ENTROPY_THRESHOLD = 3.0

#: Strings where more than this fraction of characters belong to runs of three
#: or more same-case letters read like words or identifiers, not random data.
_MAX_WORD_FRACTION = 0.6
_MAX_WORD_FRACTION_WITH_CONTEXT = 0.65

_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_WORD_RUN_RE = re.compile(r"[a-z]{3,}|[A-Z]{3,}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# Subresource-integrity / lockfile hashes such as "sha512-AbC...".
_HASH_PREFIX_RE = re.compile(r"(?i)^(?:sha(?:1|224|256|384|512)|md5)[-_]")
_CONTEXT_RE = re.compile(
    r"(?i)(?:secret|token|passw|pwd|api[_.-]?key|apikey|access[_.-]?key|private|"
    r"credential|auth|bearer|signature|signing)"
)


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy of ``data`` in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def word_fraction(data: str) -> float:
    """Fraction of characters that sit in runs of 3+ same-case letters."""
    if not data:
        return 0.0
    return sum(len(run) for run in _WORD_RUN_RE.findall(data)) / len(data)


@dataclass(frozen=True)
class EntropyHit:
    start: int
    end: int
    value: str
    entropy: float
    has_context: bool


def find_high_entropy(line: str, threshold: float = DEFAULT_ENTROPY_THRESHOLD) -> List[EntropyHit]:
    """Find random-looking tokens in a single line of text.

    * With secret-like context on the line: base64-like strings of 20+ chars
      with entropy >= ``CONTEXT_ENTROPY_THRESHOLD``, or hex strings of 20+
      chars with entropy >= ``HEX_ENTROPY_THRESHOLD``.
    * Without context: base64-like strings of 32+ chars that mix upper case,
      lower case and digits, with entropy >= ``threshold``.
    """
    has_context = _CONTEXT_RE.search(line) is not None
    hits: List[EntropyHit] = []
    for match in _CANDIDATE_RE.finditer(line):
        value = match.group(0)
        start = match.start()
        if _UUID_RE.search(value) or _HASH_PREFIX_RE.match(value):
            continue
        if value.startswith("AAAA"):  # SSH public key blobs and similar binary headers
            continue
        if "base64," in line[max(0, start - 8) : start]:  # data: URI payload
            continue
        core = value.rstrip("=")
        has_digit = any(c.isdigit() for c in core)
        has_upper = any(c.isupper() for c in core)
        has_lower = any(c.islower() for c in core)
        if not has_digit or not (has_upper or has_lower):
            continue

        if _HEX_RE.fullmatch(core):
            if has_context and len(core) >= 20:
                entropy = shannon_entropy(core)
                if entropy >= HEX_ENTROPY_THRESHOLD:
                    hits.append(EntropyHit(start, match.end(), value, entropy, True))
            continue

        entropy = shannon_entropy(core)
        words = word_fraction(core)
        if (
            has_context
            and len(core) >= 20
            and entropy >= CONTEXT_ENTROPY_THRESHOLD
            and words <= _MAX_WORD_FRACTION_WITH_CONTEXT
        ):
            hits.append(EntropyHit(start, match.end(), value, entropy, True))
        elif (
            len(core) >= 32
            and has_upper
            and has_lower
            and entropy >= threshold
            and words <= _MAX_WORD_FRACTION
        ):
            hits.append(EntropyHit(start, match.end(), value, entropy, has_context))
    return hits
