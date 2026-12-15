"""Exhaustive class-group law tests for qfb.py on small discriminants."""
import sys

sys.path.insert(0, ".")
import qfb

for D in (-7, -15, -20, -35, -52, -84, -120, -260, -420, -660, -1012):
    forms = qfb.reduced_forms(D)
    ident = qfb.identity_form(D)
    assert ident in forms
    for f in forms:
        assert qfb.compose(f, ident) == f
        assert qfb.compose(f, qfb.inverse_form(f)) == ident
    for f in forms:
        for g in forms:
            h = qfb.compose(f, g)
            assert h in forms and h == qfb.compose(g, f)
    for f in forms:
        for g in forms:
            for k in forms:
                assert qfb.compose(qfb.compose(f, g), k) == qfb.compose(f, qfb.compose(g, k))
    print(f"PASS D={D} h={len(forms)}")

assert qfb.form_pow((2, 1, 3), 2) == (2, -1, 3)
assert qfb.form_pow((2, 1, 3), 3) == qfb.identity_form(-23)
print("PASS D=-23 order-3 element")

D = -10**42 - 27
seeds = []
for a in range(2, 5000):
    for b in range(0, 4 * a):
        if (b * b - D) % (4 * a) == 0:
            c = (b * b - D) // (4 * a)
            if c >= a:
                seeds.append(qfb.reduce_form((a, b, c)))
            break
    if len(seeds) >= 6:
        break
f = seeds[0]
for s in seeds[1:]:
    f = qfb.compose(f, s)
g = qfb.form_pow(seeds[0], 12345)
h = qfb.compose(f, g)
assert qfb.disc(h) == D and qfb.is_reduced(h)
assert qfb.compose(h, qfb.inverse_form(g)) == f
print("PASS 140-bit discriminant compose/power/inverse")
print("ALL QFB TESTS PASS")
