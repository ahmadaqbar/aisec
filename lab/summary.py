import json,collections,glob
for d in sorted(glob.glob('results/capture/cap[A-Z]')):
    c=collections.Counter()
    m={x['ip']:x['label'] for x in json.load(open(d+'/manifest.json'))}
    for e in map(json.loads,open(d+'/eve.json')): c[(e['event_type'], m.get(e.get('src_ip'),'benign' if e.get('src_ip')=='10.10.0.50' else 'other'))]+=1
    print(d,sorted(c.items()))
