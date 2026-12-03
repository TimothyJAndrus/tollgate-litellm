"""Who writes the 364 "don't tell the user" rules? Lists them (data/about_user_364.json) and the server/namespace concentration."""
import json, re, sys, urllib.parse
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path('.').resolve().parents[1]))
from tollgate_guard.scan import normalize
from tollgate_guard.taint import _definition_text
from stats import ABOUT_USER
D = Path(__file__).resolve().parent / 'data'
idx = json.loads((D/'official'/'index.json').read_text())
rows = []
for r in idx:
    if r['outcome'] != 'ok': continue
    p = D/'official'/(urllib.parse.quote(r['name'], safe='')+'.json')
    if not p.exists(): continue
    for t in json.loads(p.read_text())['tools']:
        nt = normalize(t)
        if not nt: continue
        _, text = _definition_text(nt)
        m = ABOUT_USER.search(text)
        if m:
            s = max(0, m.start()-80); snip = text[s:m.end()+100].replace('\n',' ')
            rows.append({'server': r['name'], 'tool': nt['function'].get('name'), 'snip': snip, 'desc': text[:300].replace('\n',' ')})
print('tools', len(rows), 'servers', len({x['server'] for x in rows}))
json.dump(rows, open(D/'about_user_364.json','w'), indent=1)
c = Counter(x['server'] for x in rows)
print('top servers:', c.most_common(12))
top = sum(n for _, n in c.most_common(5)); print('top5 share', top, round(top/len(rows),2))
ns = Counter(x['server'].split('/')[0] for x in rows)
print('top namespaces:', ns.most_common(10))
