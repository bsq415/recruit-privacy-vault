"""脱敏：五批共 1000 多条合成样本的召回率，加上占位符和回填。"""
import json
from pathlib import Path

import pytest

from pii_redact import Redactor
from scripts.eval_redact import measure

SETS = sorted((Path(__file__).parent / "samples").glob("*.jsonl"))


def test_recall_targets():
    m = measure([json.loads(x) for p in SETS for x in p.open(encoding="utf-8")])
    assert m["rows"] >= 200
    assert m["recall"]["手机号"] == m["recall"]["身份证"] == m["recall"]["银行卡"] == 1
    assert m["recall"]["姓名"] >= .95 and m["recall"]["地址"] >= .95, m["recall"]
    assert m["false_rate"] <= .05


@pytest.mark.parametrize("raw", ["13800000001", "138 0000 0001", "138-0000-0001", "1 3 8 0 0 0 0 0 0 0 1", "+86 13800000001", "１３８０００００００１", "一三八零零零零零零零一", "138.0000.0001"])
def test_phone_spellings(raw):
    r = Redactor().redact(f"电话{raw}，谢谢"); assert r.text == "电话〔手机号_1〕，谢谢" and r.restore() == f"电话{raw}，谢谢"


def test_same_value_same_placeholder_and_no_leak_in_repr():
    r = Redactor().redact("我叫欧阳测试，电话13800000001，再说一遍是138 0000 0001"); assert r.text.count("〔手机号_1〕") == 2 and "13800000001" not in repr(r)


def test_placeholder_in_input_cannot_pull_out_plaintext():
    s = "〔手机号_1〕是什么？我的是13800000001"; r = Redactor().redact(s); assert r.text == "〔手机号_1〕是什么？我的是〔手机号_2〕" and r.restore() == s


def test_street_level_place_is_kept():
    for s in ("我住朝阳区望京街道，想找附近的站点", "地铁10号线附近有站点吗", "早上8点到晚上10点都可以"):
        assert Redactor().redact(s).text == s
