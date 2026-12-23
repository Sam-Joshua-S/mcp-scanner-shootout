from stats import mcnemar_exact, precision_at, wilson


def close(a, b, tol=1e-4):
    return abs(a - b) < tol


def test_wilson_known_values():
    # hand-computed with the closed form, z = 1.959964
    p, lo, hi = wilson(0, 10)
    assert p == 0 and lo == 0 and close(hi, 0.277533)
    p, lo, hi = wilson(5, 10)
    assert close(lo, 0.236593) and close(hi, 0.763407)
    p, lo, hi = wilson(10, 10)
    assert close(lo, 0.722467) and close(hi, 1.0)
    p, lo, hi = wilson(81, 263)
    assert close(p, 0.307985) and close(lo, 0.255289) and close(hi, 0.366210)


def test_wilson_empty():
    assert wilson(0, 0) == (None, None, None)


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert close(mcnemar_exact(0, 5), 2 * (1 / 32))  # 0.0625
    assert close(mcnemar_exact(3, 3), 1.0)
    assert close(mcnemar_exact(1, 9), 2 * (1 + 10) / 1024)


def test_precision_at_prevalence():
    assert close(precision_at(0.8, 0.1, 0.5), 0.888889)
    assert close(precision_at(0.8, 0.1, 0.01), 0.008 / (0.008 + 0.099))
    assert precision_at(0.0, 0.0, 0.1) is None
