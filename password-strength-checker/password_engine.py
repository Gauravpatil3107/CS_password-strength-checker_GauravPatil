"""Core password strength analysis and cryptographic generation engine."""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass, asdict

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "12345", "1234567", "1234567890",
    "qwerty", "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "123456a", "michael", "superman",
    "696969", "batman", "trustno1", "iloveyou", "princess", "admin", "welcome",
    "login", "dragon", "baseball", "sunshine", "ashley", "bailey", "passw0rd",
    "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars",
    "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper",
    "111111", "zxcvbnm", "555555", "11111111", "131313", "freedom", "777777",
    "pass", "maggie", "159753", "aaaaaa", "ginger", "joshua", "nicole", "chelsea",
    "biteme", "matthew", "access", "yankees", "987654321", "dallas", "austin",
    "thunder", "taylor", "matrix", "admin123", "root", "toor", "guest", "user",
    "test", "changeme", "default", "secret", "qwerty123", "india123", "gaurav",
}

KEYBOARD_ROWS = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "abcdefghijklmnopqrstuvwxyz",
]

LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "8": "b",
    "3": "e",
    "1": "i",
    "!": "i",
    "|": "l",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
})

PASSPHRASE_WORDS = [
    "anchor", "atlas", "aurora", "badge", "beacon", "binary", "blizzard", "boulder",
    "breeze", "bridge", "bronze", "canyon", "carbon", "cascade", "castle", "cedar",
    "cipher", "citadel", "cloud", "cobalt", "comet", "compass", "copper", "coral",
    "cosmos", "crater", "crimson", "crystal", "cyber", "delta", "desert", "diamond",
    "dolphin", "dragon", "drift", "eclipse", "ember", "emerald", "enigma", "epoch",
    "falcon", "feather", "filter", "fjord", "flame", "forest", "fortress", "fossil",
    "frost", "galaxy", "garden", "garnet", "gateway", "gecko", "geyser", "glacier",
    "granite", "gravity", "griffin", "harbor", "harvest", "haven", "hazard", "helium",
    "helmet", "horizon", "hunter", "iceberg", "ignite", "indigo", "iron", "island",
    "ivory", "jacket", "jaguar", "jasper", "javelin", "juniper", "karma", "kernel",
    "kestrel", "keystone", "kinetic", "knight", "lagoon", "lantern", "laser", "laurel",
    "legend", "lemon", "leopard", "liberty", "lightning", "linen", "lotus", "lunar",
    "magnet", "mammoth", "maple", "marble", "matrix", "meadow", "mercury", "meteor",
    "mirage", "monarch", "monolith", "monsoon", "mosaic", "mountain", "nebula", "nectar",
    "network", "nickel", "nimbus", "nomad", "north", "nova", "oasis", "obsidian",
    "ocean", "octave", "omega", "onyx", "opal", "oracle", "orbit", "orchid",
    "osprey", "outpost", "oxygen", "pacific", "paladin", "panther", "paradox", "parcel",
    "parrot", "passion", "patriot", "pebble", "pelican", "pendulum", "penguin", "pepper",
    "phantom", "phoenix", "photon", "pioneer", "planet", "plasma", "platinum", "plaza",
    "pocket", "polar", "polygon", "portal", "prairie", "prism", "proton", "pulse",
    "pyramid", "python", "quantum", "quartz", "quasar", "quest", "quiver", "radar",
    "radiant", "rainbow", "raptor", "raven", "reactor", "redwood", "reef", "relic",
    "rescue", "rhythm", "ridge", "ripple", "river", "rocket", "ruby", "runway",
    "saffron", "safari", "sapphire", "saturn", "scarlet", "scepter", "scholar", "scorpion",
    "scout", "scroll", "sector", "sentinel", "sequoia", "serpent", "shadow", "shield",
    "shimmer", "sierra", "signal", "silver", "skyline", "solar", "solstice", "sonar",
    "sonic", "spark", "spectra", "sphere", "sphinx", "spiral", "spruce", "starlight",
    "static", "stealth", "stellar", "stone", "storm", "strata", "stream", "stride",
    "summit", "sundial", "sunrise", "sunset", "surge", "swift", "symbol", "synergy",
    "talisman", "tango", "tempest", "temple", "terra", "thistle", "thunder", "tiger",
    "timber", "titan", "topaz", "tornado", "torrent", "tower", "tracer", "transit",
    "treasure", "trident", "trilogy", "tundra", "turbine", "turf", "twilight", "typhoon",
    "ultra", "umber", "umbrella", "unicorn", "unison", "uplink", "uranium", "utopia",
    "valiant", "valley", "vanguard", "vector", "velvet", "venture", "verdict", "vertex",
    "vessel", "vibrant", "victor", "viking", "violet", "viper", "virtue", "vision",
    "vortex", "voyager", "vulcan", "walnut", "warden", "warrior", "watcher", "waterfall",
    "wave", "whisper", "wildcat", "willow", "window", "winter", "wisdom", "wizard",
    "wolf", "wonder", "xenon", "yonder", "zenith", "zephyr", "zinc", "zodiac",
]


@dataclass
class AnalysisResult:
    length: int
    score: int
    rating: str
    rating_color: str
    entropy_bits: float
    effective_entropy_bits: float
    pool_size: int
    has_upper: bool
    has_lower: bool
    has_digit: bool
    has_symbol: bool
    crack_times: dict[str, str]
    issues: list[str]
    issue_tags: list[str]
    recommendations: list[str]
    checklist: list[dict[str, object]]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 second)"
    intervals = [
        ("centuries", 60 * 60 * 24 * 365 * 100),
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for unit, unit_seconds in intervals:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value >= 1e6:
                return f"{value:.2e} {unit}"
            rounded = round(value, 1)
            label = unit[:-1] if rounded == 1 else unit
            return f"~{rounded:g} {label}"
    return "Instant"


def _find_sequences(password: str) -> list[str]:
    lower = password.lower()
    found: list[str] = []
    for row in KEYBOARD_ROWS:
        rev = row[::-1]
        for seq_source in (row, rev):
            for idx in range(len(seq_source) - 3):
                chunk = seq_source[idx : idx + 4]
                if chunk in lower:
                    found.append(chunk)
    return list(dict.fromkeys(found))


def _detect_dictionary_match(password: str) -> str | None:
    lower = password.lower()
    normalized = lower.translate(LEET_MAP)
    stripped_edges = re.sub(r"^[^a-z]+|[^a-z]+$", "", normalized)

    for candidate in (lower, normalized, stripped_edges):
        if candidate and candidate in COMMON_PASSWORDS:
            return candidate

    for word in COMMON_PASSWORDS:
        if len(word) >= 5 and (word in lower or word in normalized):
            return word
    return None


def analyze_password(password: str) -> AnalysisResult:
    """Analyze password complexity, entropy, predictability, and crack resistance."""
    if not password:
        return AnalysisResult(
            length=0,
            score=0,
            rating="Critical",
            rating_color="critical",
            entropy_bits=0.0,
            effective_entropy_bits=0.0,
            pool_size=0,
            has_upper=False,
            has_lower=False,
            has_digit=False,
            has_symbol=False,
            crack_times={
                "online_throttled": "Instant",
                "offline_bcrypt": "Instant",
                "offline_gpu_fast": "Instant",
            },
            issues=["No password entered."],
            issue_tags=["empty"],
            recommendations=["Enter a password or generate one using the secure generator."],
            checklist=[
                {"label": "At least 12 characters", "passed": False},
                {"label": "Uppercase letters (A-Z)", "passed": False},
                {"label": "Lowercase letters (a-z)", "passed": False},
                {"label": "Numbers (0-9)", "passed": False},
                {"label": "Special symbols (!@#$...)", "passed": False},
                {"label": "No common words or patterns", "passed": False},
            ],
        )

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    raw_entropy = length * math.log2(pool_size) if pool_size > 0 else 0.0

    # Calculate Shannon uniqueness adjustment and pattern penalties
    unique_ratio = len(set(password)) / length
    effective_entropy = raw_entropy * (0.45 + 0.55 * unique_ratio)

    issues: list[str] = []
    issue_tags: list[str] = []
    recommendations: list[str] = []
    penalty = 0

    if length < 8:
        issues.append("Password is shorter than 8 characters, making brute-force attacks trivial.")
        issue_tags.append("too_short")
        recommendations.append("Increase password length to at least 12-16 characters.")
        penalty += 30
    elif length < 12:
        issues.append("Password is under 12 characters; modern GPUs can crack short passwords faster.")
        issue_tags.append("short_length")
        recommendations.append("Extend length to 12+ characters (or use a 4-word passphrase).")
        penalty += 12

    if not has_upper:
        recommendations.append("Add uppercase letters (A-Z) to expand the character search space.")
    if not has_lower:
        recommendations.append("Include lowercase letters (a-z) for balanced character diversity.")
    if not has_digit:
        recommendations.append("Include numeric digits (0-9) in non-predictable positions.")
    if not has_symbol:
        recommendations.append("Add special symbols (e.g., !, @, #, $, %) to increase entropy.")

    if sum([has_upper, has_lower, has_digit, has_symbol]) < 3:
        issues.append("Low character diversity (fewer than 3 character classes used).")
        issue_tags.append("low_diversity")
        penalty += 15

    dict_match = _detect_dictionary_match(password)
    if dict_match:
        issues.append(
            f"Matches or contains a commonly breached/dictionary pattern ('{dict_match}'), "
            "which attackers test first even with leetspeak substitutions."
        )
        issue_tags.append("common_pattern")
        recommendations.append("Avoid dictionary words, names, and predictable leetspeak like '@' for 'a'.")
        effective_entropy = min(effective_entropy, 24.0)
        penalty += 35

    sequences = _find_sequences(password)
    if sequences:
        issues.append(
            f"Contains predictable keyboard or alphanumeric sequence ({', '.join(sequences[:2])})."
        )
        issue_tags.append("sequential_pattern")
        recommendations.append("Remove sequential patterns like '1234', 'abcd', or 'qwerty'.")
        effective_entropy *= 0.72
        penalty += 18

    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains 3 or more repeated consecutive characters (e.g., 'aaa' or '111').")
        issue_tags.append("repeated_chars")
        recommendations.append("Avoid repeating the same character consecutively.")
        effective_entropy *= 0.78
        penalty += 12

    if re.search(r"(19\d\d|20[0-2]\d)", password):
        issues.append("Contains a year-like 4-digit pattern (1900-2029), which attackers prioritize.")
        issue_tags.append("date_pattern")
        recommendations.append("Do not embed birth years or current years inside passwords.")
        penalty += 8

    if any(c.isspace() for c in password) and length >= 14 and not dict_match:
        # Multi-word passphrase bonus if not matching a single common phrase
        effective_entropy += 6

    # Compute normalized 0-100 score combining effective entropy, diversity, and penalties
    diversity_count = sum([has_upper, has_lower, has_digit, has_symbol])
    base_score = min(80.0, (effective_entropy / 85.0) * 80.0) + (diversity_count * 5.0)
    score = int(max(3, min(100, round(base_score - penalty))))

    if dict_match and len(password) <= 12:
        score = min(score, 28)

    if score >= 85:
        rating = "Very Strong"
        rating_color = "very-strong"
    elif score >= 68:
        rating = "Strong"
        rating_color = "strong"
    elif score >= 45:
        rating = "Fair"
        rating_color = "fair"
    elif score >= 25:
        rating = "Weak"
        rating_color = "weak"
    else:
        rating = "Critical"
        rating_color = "critical"

    # Estimate brute-force times (average half the search space = 2^(entropy - 1))
    combinations = 2 ** max(1.0, effective_entropy - 1.0)
    crack_times = {
        "online_throttled": _format_duration(combinations / 100.0),         # 100 guesses/sec
        "offline_bcrypt": _format_duration(combinations / 1e4),            # 10,000 guesses/sec
        "offline_gpu_fast": _format_duration(combinations / 1e10),         # 10 billion guesses/sec
    }

    if not issues:
        issues.append("No common dictionary words or predictable patterns detected.")
    if not recommendations:
        recommendations.append(
            "Excellent password hygiene! Store it in a reputable password manager and enable MFA."
        )

    checklist = [
        {"label": "At least 12 characters", "passed": length >= 12},
        {"label": "Uppercase letters (A-Z)", "passed": has_upper},
        {"label": "Lowercase letters (a-z)", "passed": has_lower},
        {"label": "Numbers (0-9)", "passed": has_digit},
        {"label": "Special symbols (!@#$...)", "passed": has_symbol},
        {"label": "No common words or patterns", "passed": not bool(dict_match or sequences)},
    ]

    return AnalysisResult(
        length=length,
        score=score,
        rating=rating,
        rating_color=rating_color,
        entropy_bits=round(raw_entropy, 2),
        effective_entropy_bits=round(effective_entropy, 2),
        pool_size=pool_size,
        has_upper=has_upper,
        has_lower=has_lower,
        has_digit=has_digit,
        has_symbol=has_symbol,
        crack_times=crack_times,
        issues=issues,
        issue_tags=issue_tags,
        recommendations=recommendations,
        checklist=checklist,
    )


def generate_secure_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = True,
) -> str:
    """Generate a cryptographically random password guaranteeing each selected class."""
    length = max(8, min(64, int(length)))
    ambiguous = set("il1Lo0O")

    pools: list[str] = []
    if use_lower:
        chars = string.ascii_lowercase
        pools.append("".join(c for c in chars if not exclude_ambiguous or c not in ambiguous))
    if use_upper:
        chars = string.ascii_uppercase
        pools.append("".join(c for c in chars if not exclude_ambiguous or c not in ambiguous))
    if use_digits:
        chars = string.digits
        pools.append("".join(c for c in chars if not exclude_ambiguous or c not in ambiguous))
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}?")

    if not pools:
        pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]

    required = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)
    remaining = [secrets.choice(combined) for _ in range(max(0, length - len(required)))]
    password_chars = required + remaining
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])


def generate_passphrase(word_count: int = 4, separator: str = "-") -> str:
    """Generate a high-entropy, human-memorable passphrase using CSPRNG."""
    word_count = max(3, min(8, int(word_count)))
    chosen = [secrets.choice(PASSPHRASE_WORDS).capitalize() for _ in range(word_count)]
    suffix_num = secrets.randbelow(90) + 10
    return f"{separator.join(chosen)}{separator}{suffix_num}"
