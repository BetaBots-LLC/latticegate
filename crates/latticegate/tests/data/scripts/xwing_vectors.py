"""Extract Appendix C test vectors of draft-connolly-cfrg-xwing-kem-11 into 'name hex' lines."""
import re, sys
lines = open(sys.argv[1], encoding='utf-8').read().split('\n')
start = next(i for i, l in enumerate(lines) if l.startswith('Appendix C.  Test vectors'))
end = next(i for i, l in enumerate(lines) if l.startswith('Appendix D.'))
vecs = []; cur = None; field = None
for l in lines[start+2:end]:
    if l.startswith('Connolly, et al.') or l.startswith('Internet-Draft') or l.startswith('\f'):
        continue
    m = re.match(r'^([a-z]+)\s*([0-9a-f]*)\s*$', l)
    if m and not l.startswith(' '):
        field = m.group(1)
        if field == 'seed':
            cur = {}; vecs.append(cur)
        cur[field] = m.group(2)
        continue
    s = l.strip()
    if s and re.fullmatch(r'[0-9a-f]+', s) and field:
        cur[field] += s
sizes = {'seed': 32, 'sk': 32, 'pk': 1216, 'eseed': 64, 'ct': 1120, 'ss': 32}
out = []
for n, v in enumerate(vecs):
    assert set(v) == set(sizes), v.keys()
    for k, size in sizes.items():
        assert len(v[k]) == 2 * size, (n, k, len(v[k]))
        out.append(f"{k} {v[k]}")
    out.append("")
sys.stdout.write("\n".join(out))
print(len(vecs), "vectors", file=sys.stderr)
