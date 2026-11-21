import json

d = json.load(open('datasets/evaluation_results.json', encoding='utf-8'))
print(f"{'Category':<22} | {'Rule F1':<8} | {'ML F1':<8} | {'Ens F1':<8} | {'Ens Prec':<8} | {'Ens Rec':<8}")
print("-" * 75)
for lbl in d['labels']:
    r = d['models']['rule_based']['per_class'].get(lbl, {})
    m = d['models']['ml_classifier']['per_class'].get(lbl, {})
    e = d['models']['ensemble']['per_class'].get(lbl, {})
    print(f"{lbl:<22} | {r.get('f1-score', 0):<8.2f} | {m.get('f1-score', 0):<8.2f} | {e.get('f1-score', 0):<8.2f} | {e.get('precision', 0):<8.2f} | {e.get('recall', 0):<8.2f}")
