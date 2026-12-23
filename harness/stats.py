import math

Z = 1.959963984540054


def wilson(k, n, z=Z):
    """95% Wilson score interval for k successes out of n. Returns (p, lo, hi); n == 0 -> (None, None, None)."""
    if n == 0:
        return (None, None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (p, max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(b, c):
    """Two-sided exact McNemar p-value for discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2**n
    return min(1.0, 2 * p)


def precision_at(tpr, fpr, prevalence):
    if tpr is None or fpr is None:
        return None
    num = tpr * prevalence
    den = num + fpr * (1 - prevalence)
    return None if den == 0 else num / den
