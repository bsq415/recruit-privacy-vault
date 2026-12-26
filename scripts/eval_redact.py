"""评测脱敏：python -m scripts.eval_redact [样本文件 ...] [-v]   不写文件名就评测 tests/samples 下全部样本
召回：标注的那一段每个字都被遮住才算；遮成别的类型也算遮住，但另计「类型标错」。误报：遮住的片段和任何标注都不重叠。"""
import json
import sys
from collections import Counter
from pathlib import Path

from pii_redact import Redactor

KINDS = ("手机号", "身份证", "银行卡", "姓名", "地址")


def measure(rows):
    red, total, hit, wrong, pred, fp, neg, neg_bad, notes = Redactor(), Counter(), Counter(), Counter(), Counter(), Counter(), 0, 0, []
    for r in rows:
        res = red.redact(r["text"]); cov = [None] * len(r["text"]); bad = 0
        assert res.restore() == r["text"]
        for a, b, k, _ in res.spans:
            cov[a:b] = [k] * (b - a); pred[k] += 1
            if not any(a < y and x < b for x, y, _ in r["spans"]):
                fp[k] += 1; bad = 1; notes.append(f"误报 {k}「{r['text'][a:b]}」 {r['text']}")
        for a, b, k in r["spans"]:
            total[k] += 1; ok = all(cov[a:b]); hit[k] += ok; wrong[k] += ok and set(cov[a:b]) != {k}
            if not ok:
                notes.append(f"漏掉 {k}「{r['text'][a:b]}」 {res.text}")
        if not r["spans"]:
            neg += 1; neg_bad += bad
    return {"rows": len(rows), "neg": neg, "neg_bad": neg_bad, "total": total, "hit": hit, "wrong": wrong, "pred": pred, "fp": fp, "notes": notes,
            "recall": {k: hit[k] / total[k] for k in KINDS if total[k]}, "false_rate": sum(fp.values()) / max(1, sum(pred.values()))}


def show(title, m, verbose=False):
    print(f"{title}：{m['rows']} 条，其中不含个人信息的 {m['neg']} 条")
    for k, r in m["recall"].items():
        print(f"  {k} 召回 {m['hit'][k]}/{m['total'][k]} = {r:.1%}  误报 {m['fp'][k]}/{m['pred'][k]} 段 = {m['fp'][k] / max(1, m['pred'][k]):.1%}  类型标错 {m['wrong'][k]}")
    print(f"  误报合计 {sum(m['fp'].values())}/{sum(m['pred'].values())} 段 = {m['false_rate']:.1%}；不含个人信息的句子被误遮 {m['neg_bad']}/{m['neg']} 条")
    if verbose:
        print("\n".join(m["notes"]))


if __name__ == "__main__":
    files = [x for x in sys.argv[1:] if x != "-v"] or sorted((Path(__file__).parents[1] / "tests" / "samples").glob("*.jsonl")); every = []
    for f in files:
        rows = [json.loads(x) for x in open(f, encoding="utf-8") if x.strip()]; every += rows
        show(Path(f).name, measure(rows), "-v" in sys.argv)
    if len(files) > 1:
        show("合计", measure(every))
