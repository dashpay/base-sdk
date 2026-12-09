"""Character sets that text generated from crate metadata keeps to."""

NUM_CHARS = "0123456789"

UPPER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

LOWER_CHARS = "abcdefghijklmnopqrstuvwxyz"

ALPHA_CHARS = UPPER_CHARS + LOWER_CHARS

ALNUM_CHARS = NUM_CHARS + ALPHA_CHARS

# Printable ASCII in code order, from the space to the tilde.
ASCII_CHARS = " !\"#$%&'()*+,-./" + NUM_CHARS + ":;<=>?@" + UPPER_CHARS + "[\\]^_`" + LOWER_CHARS + "{|}~"

# Printable ASCII that a double-quoted string holds as is.
ASCII_QUOTESAFE = "".join([c for c in ASCII_CHARS.elems() if c not in "\"\\"])

# Printable ASCII that a pkg-config value holds as is, with no comment or
# variable.
ASCII_PKGCONFIGSAFE = "".join([c for c in ASCII_CHARS.elems() if c not in "#$"])
