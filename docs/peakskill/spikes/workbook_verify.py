import csv, sys, io, collections
txt = open(sys.argv[1], encoding='utf-8').read()
sheets = {}
cur=None
for line in txt.split('\n## Sheet name: '):
    name, _, body = line.partition('\n'); sheets[name.replace('## Sheet name: ','').strip()] = body
def rows(name):
    return list(csv.reader(io.StringIO(sheets[name])))
reg = {}
for r in rows('Risk Register'):
    if r and r[0].isdigit(): reg[int(r[0])] = dict(name=r[1], cat=r[2], w=int(r[3]))
score = {'Not Mitigated':0,'Partially Mitigated':0.5,'Fully Mitigated':1}
sys_rows = collections.defaultdict(list)
for r in rows('Assessments'):
    if len(r)>5 and r[1].isdigit(): sys_rows[r[0]].append((int(r[1]), r[5], r[9] if len(r)>9 else '', r[13] if len(r)>13 else ''))
for s, rr in sys_rows.items():
    num=den=0; cat=collections.defaultdict(lambda:[0,0]); gaps=0; app=0; statuses=collections.Counter(); ev=0
    for rid, st, note, ref in rr:
        statuses[st]+=1
        if note.strip() or ref.strip(): ev+=1
        if st=='Not Applicable': continue
        w=reg[rid]['w']; m=score[st]; app+=1
        num+=m*w; den+=w; cat[reg[rid]['cat']][0]+=m*w; cat[reg[rid]['cat']][1]+=w
        if w==3 and st=='Not Mitigated': gaps+=1
    subs={k:round(100*a/b,1) for k,(a,b) in cat.items()}
    print(f"{s}: index={100*num/den:.1f} applicable={app} critical_gaps={gaps} rows_with_evidence={ev}/{len(rr)} {dict(statuses)} {subs}")
print("weights:", collections.Counter(v['w'] for v in reg.values()), "cats:", collections.Counter(v['cat'] for v in reg.values()))
