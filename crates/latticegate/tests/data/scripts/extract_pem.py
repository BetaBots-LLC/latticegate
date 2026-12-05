"""Extract every PEM block from an RFC/draft text file, tagged with the most recent section heading."""
import re, sys, os, base64
src, outdir, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(outdir, exist_ok=True)
sec = "none"; inblk = None; body = []; count = {}
heading = re.compile(r'^(Appendix [A-Z]\.|[A-Z]\.[0-9.]+|[0-9]+\.[0-9.]*)\s+\S')
b64 = re.compile(r'^[A-Za-z0-9+/=]+$')
index = []
for line in open(src, encoding='utf-8'):
    raw = line.rstrip('\n')
    m = heading.match(raw)
    if m and inblk is None:
        sec = m.group(1).rstrip('.')
    s = raw.strip()
    mb = re.match(r'^-----BEGIN (.+)-----$', s)
    if mb:
        inblk = mb.group(1); body = []; continue
    me = re.match(r'^-----END (.+)-----$', s)
    if me and inblk:
        assert me.group(1) == inblk
        data = base64.b64decode(''.join(body), validate=True)
        n = count.get(sec, 0) + 1; count[sec] = n
        label = inblk.lower().replace(' ', '-')
        name = f"{prefix}-{sec.replace('Appendix ','').replace('.','_')}-{n}-{label}.pem"
        with open(os.path.join(outdir, name), 'w') as f:
            f.write(f"-----BEGIN {inblk}-----\n")
            b = base64.b64encode(data).decode()
            for i in range(0, len(b), 64): f.write(b[i:i+64] + "\n")
            f.write(f"-----END {inblk}-----\n")
        index.append((name, sec, inblk, len(data)))
        inblk = None; continue
    if inblk is not None and s and b64.match(s):
        body.append(s)
for row in index: print(*row, sep='\t')
