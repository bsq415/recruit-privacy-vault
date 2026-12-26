"""拟合姓名打分的权重（带正则的逻辑回归，纯 Python）。

    python -m scripts.fit_names          拟合并写入 pii_redact/name_weights.json
    python -m scripts.fit_names --cv     按句式分 5 组交叉验证：评估用的句式都没参与那一轮拟合
"""
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path

from pii_redact import core
from scripts import make_samples as S

R = random.Random(7)


def masked(text):
    """和正式流程一样，先遮掉号码和地址再看姓名。"""
    taken = bytearray(len(text))

    def add(a, b, *_):
        if not any(taken[a:b]):
            taken[a:b] = b"\1" * (b - a)
    h = core._half(text); red = core.Redactor()
    red._numbers(core._digits(text), h, add); red._addresses("".join("\0" if x else c for c, x in zip(h, taken)), add)
    return "".join("\0" if x else c for c, x in zip(h, taken))


def data():
    """每个句式一组：[(标注, [(起, 止, 特征)])]。姓名一半随机生成，一半取自手写名单。"""
    pool = S.N2 + S.N3 + S.H_N + S.H2_N; rnd = S.random_names(R, 1500)
    S.N2, S.N3, S.NC = pool + rnd[:len(pool)], rnd, [n for n in pool if n[:2] in core.COMPOUND]
    groups = []
    for t in dict.fromkeys(S.TPL + S.H_T + S.H2_T + S.H3_T + S.H4_T + S.MORE_TPL):
        if "{N}" in t:
            groups.append([S.fill(t) for _ in range(12)])
    groups += [[{"text": t, "spans": []}] * 4 for t in S.NEG + S.H_NEG + S.H2_NEG + S.H3_NEG + S.H4_NEG + S.MORE_NEG]
    return [[({(a, b) for a, b, k in r["spans"] if k == "姓名"}, core.candidates(masked(r["text"]))) for r in g] for g in groups]


def fit(groups, epochs=14):
    X = [(list(f.items()), (a, b) in gold, 3 if (a, b) in gold else 1) for g in groups for gold, cs in g for a, b, f in cs]
    w, g2 = defaultdict(float), defaultdict(lambda: 1e-6)
    for _ in range(epochs):
        R.shuffle(X)
        for x, y, c in X:
            e = (1 / (1 + math.exp(-max(-30, min(30, sum(w[k] * v for k, v in x))))) - y) * c
            for k, v in x:
                g = e * v + 2e-4 * w[k]; g2[k] += g * g; w[k] -= .2 * g / math.sqrt(g2[k])
    return {k: round(v, 2) for k, v in sorted(w.items(), key=lambda x: -x[1])}


def score(groups, w, th):
    """按正式流程的取法算：覆盖到的姓名数、姓名总数、误报段数、被误遮的普通句数、普通句数。"""
    hit = tot = fp = bad = neg = 0; miss = defaultdict(int)
    for i, g in enumerate(groups):
        for gold, cs in g:
            got = [x[:2] for x in core.pick(cs, w, th)]
            cov = {j for a, b in got for j in range(a, b)}
            ok = sum(set(range(a, b)) <= cov for a, b in gold); hit += ok; tot += len(gold); miss[i] += len(gold) - ok
            f = sum(not any(a < y and x < b for x, y in gold) for a, b in got); fp += f; neg += not gold; bad += bool(f) and not gold
    return hit, tot, fp, bad, neg, miss


if __name__ == "__main__":
    G = data(); names = list(dict.fromkeys(t for t in S.TPL + S.H_T + S.H2_T + S.H3_T + S.H4_T + S.MORE_TPL if "{N}" in t))
    if "--cv" in sys.argv:
        order = list(range(len(G))); R.shuffle(order); folds = [order[i::5] for i in range(5)]; ws = [fit([G[i] for i in order if i not in set(f)]) for f in folds]
        for th in (0, -.5, -1, -1.5, -2):
            rs = [score([G[i] for i in f], w, th) for f, w in zip(folds, ws)]; h, t, fp, bad, neg = (sum(r[j] for r in rs) for j in range(5))
            print(f"阈值 {th}: 未参与拟合的句式上，姓名召回 {h}/{t} = {h / t:.1%}，误报 {fp} 段，普通句误遮 {bad // 4}/{neg // 4}")
            if th == core.THRESHOLD:
                worst = sorted(((n, names[f[i]]) for f, r in zip(folds, rs) for i, n in r[5].items() if n and f[i] < len(names)), reverse=True)
        print("漏得最多的句式（每式 12 句）：", worst[:45])
    else:
        w = fit(G); h, t, fp, bad, neg, _ = score(G, w, core.THRESHOLD)
        Path(core.__file__).with_name("name_weights.json").write_text(json.dumps(w, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"拟合集：姓名召回 {h}/{t} = {h / t:.1%}，误报 {fp} 段，普通句误遮 {bad // 4}/{neg // 4}"); print(w)
