import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path

import jieba
import jieba.posseg as pseg
from jieba.posseg import emit_P as EMIT

jieba.setLogLevel(60)
SURNAMES = set("段王李张刘陈杨黄赵吴周徐孙马朱胡郭何林高罗郑梁谢宋唐许韩邓冯曹彭曾肖田董潘袁蔡蒋余于杜叶程魏苏吕丁任卢姚沈钟姜崔谭陆范汪廖石金韦贾夏付方邹熊白孟秦邱侯江尹薛闫雷龙黎史陶贺毛郝顾龚邵万覃武钱戴严莫孔向常汤康易乔赖文樊庞兰殷施洪翟安颜倪牛温芦季俞章鲁葛伍申尤毕聂柴焦齐辛管祝左涂谷祁时舒耿牟卜路詹关苗凌费纪靳盛童欧甄项曲成游阳裴席卫查屈鲍位覃霍翁隋植甘景薄单包司柏宁柯阮桂闵解强丛边冉车房华娄商冷敖滕佟岳穆米楚池晏简巫连苟仇全闻党宫扶步都耶邢郎")
FREQUENT = frozenset(SURNAMES)
SURNAMES |= set("褚戚喻窦奚酆廉邬傅皮卞湛禹狄臧伏谈茅蓝麻危刁骆虞裘缪宗宣贲郁杭诸吉钮嵇滑荣荀於惠封芮羿储汲糜松井富乌巴弓牧隗山宓蓬班仰秋仲伊栾厉戎祖符束幸韶郜蓟印宿怀蒲邰鄂索籍卓蔺屠蒙阴胥莘贡劳姬堵宰郦雍桑濮寿扈燕冀浦尚农庄瞿慕茹习宦艾鱼容古慎戈庾暨居衡满弘匡寇广禄阙沃利蔚隆巩晁勾融訾阚那饶沙乜养鞠须丰巢蒯查荆竺权盖桓佘佴仝晋楼帅缑亢况亓揭郇萧闾")
# 这些字更常见的是当普通词用，没有明确语境时不当姓氏
WORDY = set("路左车单常时向应连强全党步都扶成管解从过平曲景皮危宗宣吉滑荣惠封富巴山班秋印宿怀索卓蒙阴劳寿农居满广利融那养须丰查权盖古鱼容习麻松井牧蓝尚楼帅况")
COMPOUND = ("欧阳", "司马", "上官", "诸葛", "皇甫", "尉迟", "公孙", "慕容", "令狐", "司徒", "夏侯", "东方", "独孤", "南宫", "长孙", "宇文", "端木", "轩辕")
HAN = "\u4e00-\u9fa5"
SEP = r"[\s\-‐-―_.·]{0,3}"
CN_DIGIT = dict(zip("〇零一二三四五六七八九幺", "001234567891"))
# 紧跟在姓名后面、不可能是名字最后一个字的字
NOT_GIVEN = set("的了在想要是来今电手住年男女岁应报有没也和跟与或去到从把被给让请您你我他她它们这那就都还很会能可以吗呢吧啊呀哦号码证身微信号性籍户现本已经未曾打联地址学历工作干做跑送找问说叫称为")
STRONG = r"(?:姓名|名字(?:是|叫)?|全名|真名|本名|大名|户名|持卡人|收款人|账户名|我叫|我是|叫做|名叫|叫|本人|联系人|收件人|候选人|求职者|报名人|应聘人|推荐人|介绍人|紧急联系人|骑手|队长|站长|店长|我朋友|我同事|老乡|我弟弟|我哥哥|我弟|我哥|我姐|我妹|我老公|我老婆|我爱人|我对象|我儿子|我女儿|我室友|报名(?=\s*[:：])|(?i:name))"
STRONG_RE = re.compile(STRONG + r"\s*(?:是|叫|为|:|：|=|\||,|，|“|\"|「|【)*\s*")
FORMAL_RE = re.compile(r"(?:姓名|名字(?:是|叫)?|全名|真名|本名|户名|持卡人|收款人|账户名|我叫|叫做|名叫|联系人|收件人|候选人|报名人|应聘人|报名\s*[:：])\s*(?:是|叫|为|:|：|=|\||“|\"|「|【)*\s*$")
DOT_NAME = re.compile(rf"[{HAN}]{{1,8}}(?:[·•・‧∙][{HAN}]{{1,10}})+")
LATIN = re.compile(r"[A-Z][a-zA-Z'’\-]+(?:\s+(?:[A-Z]\.|[a-z]{2,3}|[A-Z][a-zA-Z'’\-]+)){0,3}\s+[A-Z][a-zA-Z'’\-]+|[A-Z][a-zA-Z'’\-]+")
BRAND = {"App", "Wi", "Fi", "Boss", "Python", "Android", "Apple", "Honda", "Yadea", "Niu", "Excel", "Word", "Hello", "Ok", "Vip", "Iphone", "Huawei", "Xiaomi", "Oppo", "Vivo", "Id", "Tel", "Phone", "Name", "Mobile", "Email", "Hi", "My", "The", "This", "Can", "Call", "Please", "Station", "Road", "Street", "Room", "Part", "Time", "Full"}
COMMON = set("方便 方向 方法 白天 白班 时间 时候 安全 安排 安装 安卓 高兴 高温 高峰期 周末 周一 周二 周三 周四 周五 周六 周日 明天 马上 全职 全天 全部 常常 常见 应该 于是 谢谢 成功 成都 温州 江苏 武汉 安徽 宁波 常州 金额 经验 健康 任务 程序 许多 余额 水平 路上 路口 车子 单子 单价 连续 向导 向上 管理 解决 强度 古代 平时 平台 平常 万一 易懂 盛夏 花钱 房租 房子 党员 党校 计划 计算 项目 游戏 关于 关系 单位 单独 毕业 相关 冷天 商量 商家 商场 石家庄 叶子 左转 左边 左侧 右转 罗马 向前 向后 向左 向右 向东 向西 向南 向北 向阳 向来 向他 向你 向我 向您 周围 周边 周期 周日 单价 金属 房东 时代 时常 平均 平安 简单 车库 车牌 车型 车棚 米饭 沈阳 洪水 毛病 卫生 解释 费用 充电 商店 支持 关键 包括 祝福 明显 明白 明年 管道 程度 舒服 水电 水费 高速 高中 高新 高级 金牌 白领 黄色 黄牌 黄河 龙岗 龙华 江北 江南 江西 湖南 雷雨 连夜 莫非 乐意 应聘 应届 相信 相当 强制 严格 严重 严禁 温度 康桥 曲折 和气 查询 查看 查一 都要 都能 盛大 惠州 柳州 梅州 莫名 段时间 康复 汤面 牛奶 祝你 景区 欧洲 干活 巴士 门口 文化 文员 焦急 尤其 冉冉 柴油 车站 车辆 单车 盘子".split())
RELATION = re.compile(r"(?:我朋友|我同事|我弟弟|我哥哥|我弟|我哥|我姐|我妹|我老公|我老婆|我爱人|我对象|我儿子|我女儿|我爸|我妈|我室友|老乡|推荐人|介绍人|紧急联系人|报名)\s*(?:是|叫|:)?\s*$")
WEAK = re.compile(r"(?:改成|换成|改为|更名为|把|被|请|问|刚刚|备注|麻烦|由|等|找|和|跟|与|有|及|转告|告诉|通知|联系|带|让|叫上|代替|替|帮|给|认识|感谢|是|、)\s?")
AFTER = set("是你您这约给超通来讲问申预已确昨明刚正的了在想要是来今也和跟与或到去从就都还很会能可以吗呢吧啊说带让帮已没不有报打先师女男、")
TITLE = r"(?:先生|女士|小姐|师傅|师父|同学|老师|经理|主管|大哥|大姐|大叔|阿姨|站长|队长|店长|组长|班长)"

VERB = re.compile("说|讲|问|表示|到不了|来不了|没来|迟到|请假|已经?|今天|明天|昨天|刚才|申请|预约|放弃|超时|介绍|接电话|约了|这边|改到|想|要|今年|性别|男|女|的(?:电话|手机|面试|名字|身份证|地址|卡号|号码)")
LONGER = 2.0          # 三个字的候选加这么多分
_w = Path(__file__).with_name("name_weights.json")
THRESHOLD = -0.5          # 往下调漏得更少、误遮更多
WEIGHTS = json.loads(_w.read_text(encoding="utf-8")) if _w.exists() else {}

NUM = "[0-9一二三四五六七八九十百零〇两甲乙丙丁A-Za-z]"
PLACE_END = "延线|沿线|环线|省|市|区|县|旗|镇|乡|街道|大道|大街|马路|公路|路|街|道|巷|胡同|里弄|村|屯|庄|寨|小区|社区|花园|家园|公寓|新村|新城|广场|大厦|中心|苑|园|城|府|湾|庭|居|里|坊|期|组|队|宿舍|厂|学校|大学|酒店|国际"
PLACE = rf"(?:[{HAN}A-Za-z0-9]{{1,14}}?(?:{PLACE_END}))"
UNIT = r"(?:号院|号楼|号|弄|栋|幢|座|塔|单元|门|排|楼|层|室|房|户|组|#|[Ff](?![A-Za-z]))"
DETAIL = rf"(?:(?:[东西南北中前后]?[头侧边口段]\s?)?[附第]?{NUM}{{1,6}}(?:[\-—–之~]{NUM}{{1,5}}){{0,3}}\s*{UNIT}(?!线|早|晚|上午|下午|中午|前|之后|以后|面试|开始|截止|到|员工|窗口|车|机)|(?:东|西|南|北|中)(?:侧|门|户|单元)|[0-9]{{1,4}}(?:[\-—–][0-9A-Za-z]{{1,5}}){{1,3}}|(?<=[栋幢座塔楼元号门])\s*[A-Za-z]?[0-9]{{2,5}}(?![0-9岁年月日元块点号])|(?<=中心|大厦|广场|公寓|花园|小区|大楼|国际)\s*[A-Za-z]?[0-9]{{3,4}}(?![0-9岁年月日元块点号]))"
ADDRESS = re.compile(rf"{PLACE}(?:[\s,，、]{{0,2}}{PLACE}){{0,8}}(?:[\s,，、]{{0,2}}(?:{DETAIL}|{PLACE})){{0,3}}[\s,，、]{{0,2}}{DETAIL}(?:[\s,，、\-]{{0,2}}(?:{DETAIL}|[0-9]{{2,5}}(?![0-9岁年月日元块点号])|[{HAN}]{{2,8}}?\s?{DETAIL}))*")
ADDR_LEAD = re.compile(r"^.*?(?:我家住在|现在住在|目前住在|住在|家住|住址|地址|家在|现居|居住地|居住|位于|送到|寄到|寄给|搬到|搬去|在|住|是|为|到|:|：)(?=.{4,})")


def _digits(text):
    """逐字换算成半角和阿拉伯数字，长度不变，位置才能对回原文。"""
    out = []
    for ch in text:
        n = unicodedata.normalize("NFKC", ch)
        n = n if len(n) == 1 else ch
        out.append(CN_DIGIT.get(n, n))
    return "".join(out)


def _half(text):
    return "".join(n if len(n := unicodedata.normalize("NFKC", c)) == 1 else c for c in text)


def _date_ok(s):
    try:
        return 1900 <= date(int(s[:4]), int(s[4:6]), int(s[6:8])).year <= 2100
    except ValueError:
        return False


def _id_checksum(s):
    return "10X98765432"[sum(int(a) * b for a, b in zip(s, (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2))) % 11] == s[17]


def _luhn(s):
    return sum(sum(divmod(int(d) * (1 + i % 2), 10)) for i, d in enumerate(reversed(s))) % 10 == 0


ID18 = re.compile(rf"(?<!\d)[1-9](?:{SEP}\d){{16}}{SEP}[\dXx](?![\dA-Za-z])")
ID15 = re.compile(r"(?<!\d)[1-9]\d{14}(?!\d)")
BANK = re.compile(rf"(?<!\d)\d(?:{SEP}\d){{14,18}}(?!\d)")
PHONE_STD = re.compile(r"(?<!\d)(?:[+(（]{0,2}(?:00)?86[)）]?[\s\-]{0,2})?1[3-9]\d([\s\-.]?)\d{4}\1\d{4}(?!\d)")
PHONE = re.compile(rf"(?<!\d)(?:[+(（]{{0,2}}(?:00)?86[)）]?{SEP})?1{SEP}[3-9](?:{SEP}\d){{9}}(?!\d)")
LONG = re.compile(r"\d{22,}[Xx]?")


@dataclass
class Redacted:
    text: str
    mapping: dict = field(repr=False)          # 占位符 -> 明文；repr 里不显示，避免误进日志
    spans: list = field(repr=False)            # (起, 止, 类型, 把握)

    def restore(self, text=None):
        text = self.text if text is None else text
        return re.sub(r"〔[^〔〕]+_\d+〕", lambda m: self.mapping.get(m[0], m[0]), text)


class Redactor:
    def __init__(self, extra_names=()):
        self.extra = sorted(extra_names, key=len, reverse=True)

    def find(self, text):
        spans, taken = [], bytearray(len(text))

        def add(a, b, kind, conf):
            while a < b and text[a] in " \t\n,，、:：-":
                a += 1
            while b > a and text[b - 1] in " \t\n,，、:：-":
                b -= 1
            if a < b and not any(taken[a:b]):
                taken[a:b] = b"\1" * (b - a); spans.append((a, b, kind, conf))

        t = _digits(text); h = _half(text)
        self._numbers(t, h, add)
        masked = "".join("\0" if taken[i] else c for i, c in enumerate(h))
        self._addresses(masked, add)
        masked = "".join("\0" if taken[i] else c for i, c in enumerate(h))
        self._names(masked, add)
        return sorted(spans)

    def redact(self, text):
        spans, mapping, seen, count, out, pos = self.find(text), {}, {}, {}, [], 0
        for a, b, kind, _ in spans:
            raw = text[a:b]
            key = (kind, re.sub(r"\D", "", _digits(raw))[-11:] if kind == "手机号" else re.sub(r"\s", "", raw))
            if key not in seen:
                count[kind] = count.get(kind, 0) + 1
                while (ph := f"〔{kind}_{count[kind]}〕") in text:      # 原文里已有同样的占位符时换下一个序号
                    count[kind] += 1
                seen[key] = ph; mapping[ph] = raw
            out += [text[pos:a], seen[key]]; pos = b
        return Redacted("".join(out + [text[pos:]]), mapping, spans)

    # ---- 号码
    def _numbers(self, t, h, add):
        for m in LONG.finditer(t):                                   # 几个号码连写在一起
            s, i = m[0], 0
            while i < len(s):
                w = s[i:i + 18]
                if len(w) == 18 and w[:17].isdigit() and _date_ok(w[6:14]) and _id_checksum(w.upper()):
                    add(m.start() + i, m.start() + i + 18, "身份证", .95); i += 18
                elif re.match(r"1[3-9]\d{9}", s[i:]) and (len(s) - i == 11 or len(s) - i >= 29 or i >= 18):
                    add(m.start() + i, m.start() + i + 11, "手机号", .8); i += 11
                else:
                    i += 1
        for m in ID18.finditer(t):
            s = re.sub(r"[^\dXx]", "", m[0]).upper()
            if _date_ok(s[6:14]) or re.search(r"身份证|证件", h[max(0, m.start() - 14):m.start()]):
                add(m.start(), m.end(), "身份证", .99 if _date_ok(s[6:14]) and _id_checksum(s) else .7)
        for m in ID15.finditer(t):
            if _date_ok("19" + m[0][6:12]) and re.search(r"身份证|证件", h[max(0, m.start() - 14):m.start()]):
                add(m.start(), m.end(), "身份证", .7)
        for m in BANK.finditer(t):
            s = re.sub(r"\D", "", m[0]); near = h[max(0, m.start() - 14):m.start()]
            card = s[0] != "1" and re.search(r"卡号|银行|卡|账号|帐号|账户|尾号|[工农中建交招]行", near)
            if (len(s) >= 16 and s[0] in "3456" and _luhn(s) and not re.search(r"订单|单号|流水|编号", near)) or card:
                add(m.start(), m.end(), "银行卡", .95 if _luhn(s) else .7)
        for m in [*PHONE_STD.finditer(t), *PHONE.finditer(t)]:
            before = t[max(0, m.start() - 4):m.start()]
            if len(re.sub(r"\D", "", m[0])) >= 11 and not re.search(r"\d[\-_]$", before):
                add(m.start(), m.end(), "手机号", .95)

    # ---- 详细地址：必须写到门牌、楼栋这一级，只到街道的不动
    def _addresses(self, h, add):
        for m in ADDRESS.finditer(h):
            a = m.start(); lead = ADDR_LEAD.match(m[0])
            if lead and re.search(PLACE_END, m[0][lead.end():]):
                a += lead.end()
            add(a, m.end(), "地址", .9)

    # ---- 姓名
    def _names(self, h, add):
        for w in self.extra:
            for m in re.finditer(re.escape(w), h):
                add(m.start(), m.end(), "姓名", 1)
        for m in DOT_NAME.finditer(h):
            a, b = m.span(); lead = [x.end() for x in STRONG_RE.finditer(h, a, b)]
            a = lead[-1] if lead and lead[-1] < m[0].index(re.search("[·•・‧∙]", m[0])[0]) + a else a
            tail = re.search(r"(?:想|要|的|来|今年|电话|手机|报名|先生|女士|师傅).*$", h[a:b])
            add(a, a + tail.start() if tail else b, "姓名", .9)
        for m in STRONG_RE.finditer(h):
            b = m.end(); lm = LATIN.match(h, b)
            if lm and lm[0].split()[0].capitalize() not in BRAND:
                add(b, lm.end(), "姓名", .9)
        for m in LATIN.finditer(h):
            ws = m[0].split()
            if len(ws) >= 2 and not any(w.capitalize() in BRAND for w in ws):
                add(*m.span(), "姓名", .6)
        # 中文姓名：给每个候选打分，从高到低取，互不重叠
        for a, b, z in pick(candidates(h), WEIGHTS, THRESHOLD):
            add(a, b, "姓名", round(1 / (1 + math.exp(-z)), 2))
        for m in FORMAL_RE.finditer(h):                               # 「姓名：阿明」这类不带姓氏的
            whole = re.match(rf"[{HAN}]{{2,4}}(?=\s*(?:[^{HAN}\s]|$))", h[m.end():])
            if whole and not word_freq(whole[0]) and not set(whole[0]) & NOT_GIVEN:
                add(m.end(), m.end() + whole.end(), "姓名", .6)


# ---- 中文姓名候选与特征
@lru_cache(20000)
def word_freq(s):
    """词典里普通词的词频，人名和查不到的词算 0。"""
    n = jieba.dt.FREQ.get(s) or 0
    return 0 if len(s) < 2 or not n or any(x.flag.startswith("nr") for x in pseg.cut(s, HMM=False) if x.word == s) and s not in COMMON else n


@lru_cache(20000)
def given_score(c, last):
    """这个字出现在名字里的倾向：jieba 自带人名用字概率，减去它平时的出现概率。"""
    e = max(EMIT.get((k, "nr"), {}).get(c, -16) for k in ("E" if last else "M", "E"))
    return max(-4, min(6, e - math.log(max(1, jieba.dt.FREQ.get(c) or 0) / jieba.dt.total)))


def pick(cands, weights, threshold):
    """从高分到低分取互不重叠的候选。两个字和三个字都够格时偏向三个字：多遮一个字比漏一个字好。"""
    got = []
    scored = [(sum(weights.get(k, 0) * v for k, v in f.items()), a, b, f) for a, b, f in cands]
    for _, z, a, b in sorted(((z + LONGER * ("三字" in f), z, a, b) for z, a, b, f in scored if z >= threshold), reverse=True):
        if not any(a < y and x < b for x, y, _ in got):
            got.append((a, b, z))
    return got


def candidates(h):
    """列出每个可能的姓名：(起, 止, 特征)。"""
    start, inside, pos = set(), {}, 0
    for w in jieba.cut(h, HMM=False):                                 # 词的边界，切到词中间的候选要扣分
        if len(w) > 1 and word_freq(w):
            for j in range(pos + 1, pos + len(w)):
                inside[j] = math.log10(word_freq(w) + 1)
        pos += len(w)
    pos, tagged = 0, set()
    for w in pseg.cut(h, HMM=True):
        if w.flag.startswith("nr"):
            tagged.add((pos, pos + len(w.word)))
        pos += len(w.word)
    out = []
    for i, c in enumerate(h):
        compound = h[i:i + 2] in COMPOUND
        if not compound and c not in SURNAMES:
            continue
        m = re.match(rf"[{HAN}](?:\s?[{HAN}]){{0,3}}", h[i:]); idx = [j for j, x in enumerate(m[0]) if not x.isspace()]
        left = h[max(0, i - 14):i]; f0 = {"bias": 1}
        if FORMAL_RE.search(left): f0["左_明确"] = 1
        elif RELATION.search(left): f0["左_关系"] = 1
        elif re.search(STRONG + r"\s*(?:是|叫|为|:|：|=|\||,|，|“|\"|「|【)*\s*$", left): f0["左_提示"] = 1
        elif re.search(WEAK.pattern + "$", left): f0["左_弱提示"] = 1
        elif re.search(rf"[{HAN}]$", left): f0["左_汉字"] = 1
        if re.search(r"\0[\s,，/、（(【:：]{0,2}$", left): f0["左_号码"] = 1
        if re.search(r"[:：（(]\s?$", left): f0["左_冒号括号"] = 1
        if i in inside: f0["左_切词"] = inside[i]
        for k in ((3, 4) if compound else (2, 3)):
            if len(idx) < k:
                break
            s = "".join(m[0][j] for j in idx[:k]); b = i + idx[k - 1] + 1; right = h[b:b + 8]; f = dict(f0)
            if re.match(rf"\s*{TITLE}", right): f["右_称谓"] = 1
            elif VERB.match(right): f["右_动作"] = 1
            elif right[:1] in AFTER and right: f["右_虚字"] = 1
            elif re.match(f"[{HAN}]", right): f["右_汉字"] = 1
            if re.match(r"[\s,，/、（(【:：]{0,2}(?:\0|电话|手机|身份证|联系电话)", right): f["右_号码"] = 1
            if re.match(r"[(（)）:：]", right): f["右_冒号括号"] = 1
            if b in inside: f["右_切词"] = inside[b]
            han = "右_汉字" in f or "右_虚字" in f or "右_动作" in f
            if han and ("左_明确" in f or "左_关系" in f or "左_提示" in f): f["有提示_右接汉字"] = 1
            if han and "左_弱提示" in f: f["弱提示_右接汉字"] = 1
            if not left or re.search(rf"[^{HAN}\0]\s*$", left): f["左_断开"] = 1
            if not re.match(rf"\s*[{HAN}]", right): f["右_断开"] = 1
            if (n := jieba.dt.FREQ.get(s) or 0) and not word_freq(s):   # 词典标成人名、其实是普通词的（黎明、毛巾）
                f["词_词典标人名"] = math.log10(n + 1)
            given = s[2:] if compound else s[1:]
            if "左_明确" in f or "左_关系" in f: f["有提示_整体是词"] = math.log10(word_freq(s) + 1)
            f["姓_复姓"] = compound; f["姓_少见"] = c not in FREQUENT and not compound; f["姓_常用词"] = c in WORDY and not compound
            f["词_整体"] = math.log10(word_freq(s) + 1); f["词_黑名单"] = s in COMMON or s[:2] in COMMON or s[-1] in "区市县镇乡路街村省卡" or bool(re.search(TITLE + "|[今明昨后]天|[上下中]午|晚上", s))
            f["词_前两字"] = math.log10(word_freq(s[:2]) + 1) * (k == 3); f["词_名是词"] = math.log10(word_freq(given) + 1)
            f["名_虚字"] = sum(x in NOT_GIVEN for x in given); f["名_用字"] = sum(given_score(x, j == len(given) - 1) for j, x in enumerate(given)) / len(given) / 5
            f["三字"] = len(given) == 2; f["含空格"] = idx[k - 1] != k - 1; f["分词认为是人名"] = (i, b) in tagged
            out.append((i, b, {a: float(v) for a, v in f.items() if v}))
    return out
