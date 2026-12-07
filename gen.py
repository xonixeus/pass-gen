#!/usr/bin/env python3
"""Generate strong, easy-to-read passwords.

Default mode: the password starts with a lowercase letter and contains at
least 3 lowercase letters, 3 uppercase letters, 3 digits and 3 symbols, with
the rest filled at random and the order shuffled.

Pattern mode (--pattern): an 18-character password in a fixed layout:
    lll S UUUU SS dddd S lll
    (l = lowercase, U = uppercase, d = digit, S = symbol)

Lookalike characters (i, j, l, o, I, J, L, O) are left out.
"""
import argparse
import math
import secrets
import string

LOWER = "".join(c for c in string.ascii_lowercase if c not in "ijlo")
UPPER = "".join(c for c in string.ascii_uppercase if c not in "IJLO")
DIGITS = string.digits
SYMBOLS = "@#$&"
ALL_CHARS = LOWER + UPPER + DIGITS + SYMBOLS

# Minimum count of each character type in default mode.
MIN_EACH = 3
# The first character (always lowercase) counts toward the lowercase minimum.
MIN_LENGTH = 4 * MIN_EACH
DEFAULT_LENGTH = 18

# Fixed layout for --pattern mode: one code per position.
PATTERN = "lllsUUUUssddddslll"
PATTERN_SETS = {"l": LOWER, "U": UPPER, "d": DIGITS, "s": SYMBOLS}

_rng = secrets.SystemRandom()  # cryptographically secure source, also used for shuffling


def generate_password(length: int = DEFAULT_LENGTH) -> str:
    """Return a random password of exactly `length` characters (default mode)."""
    if length < MIN_LENGTH:
        raise ValueError(f"length must be at least {MIN_LENGTH}")

    required = (
        [secrets.choice(LOWER) for _ in range(MIN_EACH - 1)]  # +1 lowercase up front
        + [secrets.choice(UPPER) for _ in range(MIN_EACH)]
        + [secrets.choice(DIGITS) for _ in range(MIN_EACH)]
        + [secrets.choice(SYMBOLS) for _ in range(MIN_EACH)]
    )
    filler = [secrets.choice(ALL_CHARS) for _ in range(length - 1 - len(required))]

    body = required + filler
    _rng.shuffle(body)
    return secrets.choice(LOWER) + "".join(body)


def generate_pattern_password(pattern: str = PATTERN) -> str:
    """Return a password that follows the fixed layout in `pattern`."""
    return "".join(secrets.choice(PATTERN_SETS[code]) for code in pattern)


def default_entropy_bits(length: int) -> float:
    """Approximate upper bound for default mode."""
    return math.log2(len(LOWER)) + (length - 1) * math.log2(len(ALL_CHARS))


def pattern_entropy_bits(pattern: str = PATTERN) -> float:
    """Exact strength of pattern mode."""
    return sum(math.log2(len(PATTERN_SETS[code])) for code in pattern)


def _length_arg(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a whole number")
    if n < MIN_LENGTH:
        raise argparse.ArgumentTypeError(f"length must be at least {MIN_LENGTH}")
    return n


def _prompt_length() -> int:
    while True:
        raw = input(f"Length (default: {DEFAULT_LENGTH}) of the password? ").strip()
        if not raw:
            return DEFAULT_LENGTH
        try:
            return _length_arg(raw)
        except argparse.ArgumentTypeError as err:
            print(f"  {err}, try again.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-p", "--pattern", action="store_true",
                        help="use the fixed 18-character layout: lll S UUUU SS dddd S lll")
    parser.add_argument("-l", "--length", type=_length_arg,
                        help=f"password length in default mode (min {MIN_LENGTH}, "
                             f"default {DEFAULT_LENGTH}); asks interactively if omitted")
    parser.add_argument("-n", "--count", type=int, default=1,
                        help="how many passwords to generate (default 1)")
    parser.add_argument("-e", "--entropy", action="store_true",
                        help="also show the approximate strength in bits")
    args = parser.parse_args()

    if args.pattern and args.length is not None:
        parser.error("--length can't be used with --pattern (the pattern is always 18 characters)")

    if args.pattern:
        make = generate_pattern_password
        bits = pattern_entropy_bits()
    else:
        length = args.length if args.length is not None else _prompt_length()
        make = lambda: generate_password(length)
        bits = default_entropy_bits(length)

    for _ in range(max(1, args.count)):
        print(make())

    if args.entropy:
        print(f"~{bits:.0f} bits of entropy")


if __name__ == "__main__":
    main()
