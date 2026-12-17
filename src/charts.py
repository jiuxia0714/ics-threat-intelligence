"""Generate analysis figures and architecture diagrams with Pillow."""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
from PIL import Image, ImageDraw, ImageFont

from config import DATA_PROCESSED, FIGURES, OUTPUT
from models import roc_auc, average_precision

FONT_REG = r"C:\Windows\Fonts\msyh.ttc"
FONT_BOLD = r"C:\Windows\Fonts\msyhbd.ttc"
FONT_SONG = r"C:\Windows\Fonts\simsun.ttc"
FONT_HEI = r"C:\Windows\Fonts\simhei.ttf"

COLORS = {
    "teal": "#2F6B66",
    "teal_light": "#E8F1EF",
    "ochre": "#C4933F",
    "ochre_light": "#F7F0E3",
    "slate": "#56667A",
    "slate_light": "#E9EDF3",
    "olive": "#8A9A5B",
    "olive_light": "#EEF2E5",
    "rose": "#B07A6A",
    "rose_light": "#F5EAE6",
    "purple": "#8B7BA5",
    "purple_light": "#EEEAF3",
    "gray": "#7A7F85",
    "grid": "#E2E5E8",
    "text": "#222222",
    "muted": "#5F6368",
}


def font(size, bold=False, family="yahei"):
    if family == "song":
        path = FONT_SONG
    elif family == "hei":
        path = FONT_HEI
    else:
        path = FONT_BOLD if bold else FONT_REG
    return ImageFont.truetype(path, size)


def text_w(draw, text, f):
    return draw.textlength(text, font=f)


def wrap(draw, text, f, max_width):
    lines = []
    for paragraph in str(text).split("\n"):
        current = ""
        for ch in paragraph:
            if text_w(draw, current + ch, f) <= max_width:
                current += ch
            else:
                if current:
                    lines.append(current)
                current = ch
        lines.append(current)
    return lines


def canvas(w=1800, h=1050):
    img = Image.new("RGB", (w, h), "white")
    return img, ImageDraw.Draw(img)


def save(img, name):
    path = FIGURES / name
    img.save(path, dpi=(220, 220))
    print("saved", path)
    return path


def base_chart(title, subtitle=None, w=1800, h=1050):
    img, draw = canvas(w, h)
    draw.text((110, 46), title, font=font(36, True), fill=COLORS["text"])
    if subtitle:
        draw.text((112, 102), subtitle, font=font(22), fill=COLORS["muted"])
    return img, draw


def hbar(filename, labels, values, title, subtitle, xlabel, fmt="{:.0f}",
         color=COLORS["teal"], width=1800, height=None):
    n = len(labels)
    height = height or max(760, 150 + n * 62)
    img, draw = base_chart(title, subtitle, width, height)
    left, right, top, bottom = 440, 110, 185, 90
    plot_w, plot_h = width - left - right, height - top - bottom
    maxv = max(values) if values else 1
    xmax = maxv * 1.12
    for i in range(6):
        x = left + plot_w * i / 5
        draw.line([(x, top), (x, top + plot_h)], fill=COLORS["grid"], width=2)
        draw.text((x, top + plot_h + 18), fmt.format(xmax * i / 5), font=font(22), fill=COLORS["muted"], anchor="ma")
    draw.line([(left, top + plot_h), (left + plot_w, top + plot_h)], fill="#A8ADB3", width=2)
    draw.text((left + plot_w / 2, height - 26), xlabel, font=font(24), fill=COLORS["muted"], anchor="ma")
    bar_h = min(44, plot_h / max(1, n) * 0.66)
    for i, (label, val) in enumerate(zip(labels, values)):
        y = top + plot_h * (i + 0.5) / n
        draw.text((left - 20, y), str(label), font=font(23), fill=COLORS["text"], anchor="rm")
        w = plot_w * val / xmax
        draw.rounded_rectangle([(left, y - bar_h / 2), (left + w, y + bar_h / 2)], radius=8, fill=color)
        draw.text((left + w + 12, y), fmt.format(val), font=font(22), fill=COLORS["text"], anchor="lm")
    return save(img, filename)


def yearly_figure(filename):
    yearly = pd.read_csv(DATA_PROCESSED / "yearly_stats.csv")
    years = yearly["year"].astype(int).tolist()
    total = yearly["total"].astype(int).tolist()
    pub = yearly["has_public_exploit"].astype(int).tolist() if "has_public_exploit" in yearly else yearly["public_exploit"].astype(int).tolist()
    kev = yearly["kev"].astype(int).tolist()
    img, draw = base_chart("2010—2026年CISA ICS公告中的CVE数量与公开利用情况",
                           "数据来源：CISA ICS-CERT/CSAF；Exploit-DB、Metasploit、CISA KEV（截至2026-12-15）",
                           h=1220)
    left, right = 130, 80
    w, h = img.size
    # top panel
    t_left, t_top, t_w, t_h = left, 180, w - left - right, 430
    max_total = max(total) * 1.13
    for i in range(5):
        y = t_top + t_h - t_h * i / 4
        draw.line([(t_left, y), (t_left + t_w, y)], fill=COLORS["grid"], width=2)
        draw.text((t_left - 16, y), f"{max_total * i / 4:.0f}", font=font(20), fill=COLORS["muted"], anchor="rm")
    step = t_w / max(1, len(years) - 1)
    bw = step * 0.60
    for i, (yr, val) in enumerate(zip(years, total)):
        x = t_left + step * i
        bh = t_h * val / max_total
        draw.rounded_rectangle([(x - bw / 2, t_top + t_h - bh), (x + bw / 2, t_top + t_h)], radius=4, fill="#A7C4BF")
        if i % 2 == 0:
            draw.text((x, t_top + t_h + 18), str(yr), font=font(19), fill=COLORS["muted"], anchor="ma")
    draw.text((t_left, t_top - 34), "新增CVE数量", font=font(22, True), fill=COLORS["text"])
    draw.line([(t_left, t_top + t_h), (t_left + t_w, t_top + t_h)], fill="#A8ADB3", width=2)
    # bottom panel
    b_left, b_top, b_w, b_h = left, 750, w - left - right, 330
    max_count = max(pub + kev + [1]) * 1.2
    for i in range(4):
        y = b_top + b_h - b_h * i / 3
        draw.line([(b_left, y), (b_left + b_w, y)], fill=COLORS["grid"], width=2)
        draw.text((b_left - 16, y), f"{max_count * i / 3:.0f}", font=font(20), fill=COLORS["muted"], anchor="rm")
    for i, yr in enumerate(years):
        x = t_left + step * i
        if i % 2 == 0:
            draw.text((x, b_top + b_h + 18), str(yr), font=font(19), fill=COLORS["muted"], anchor="ma")
    draw.text((b_left, b_top - 36), "有公开利用代码 / 进入KEV的CVE数量", font=font(22, True), fill=COLORS["text"])
    # bars for public exploit
    for i, val in enumerate(pub):
        x = t_left + step * i
        bh = b_h * val / max_count
        draw.rounded_rectangle([(x - bw / 2, b_top + b_h - bh), (x + bw / 2, b_top + b_h)], radius=3, fill=COLORS["teal"])
    # line for kev
    pts = []
    for i, val in enumerate(kev):
        x = t_left + step * i
        y = b_top + b_h - b_h * val / max_count
        pts.append((x, y))
    draw.line(pts, fill=COLORS["ochre"], width=5)
    for x, y in pts:
        draw.ellipse([(x - 7, y - 7), (x + 7, y + 7)], fill="white", outline=COLORS["ochre"], width=3)
    # legend
    lx, ly = b_left + b_w - 520, b_top - 28
    draw.rounded_rectangle([(lx, ly), (lx + 20, ly + 16)], radius=3, fill=COLORS["teal"])
    draw.text((lx + 30, ly - 4), "公开利用代码（Exploit-DB/MSF）", font=font(19), fill=COLORS["text"])
    draw.line([(lx + 340, ly + 8), (lx + 390, ly + 8)], fill=COLORS["ochre"], width=5)
    draw.ellipse([(lx + 358, ly + 1), (lx + 372, ly + 15)], fill="white", outline=COLORS["ochre"], width=3)
    draw.text((lx + 400, ly - 4), "CISA KEV", font=font(19), fill=COLORS["text"])
    draw.text((left, 1150), "注：2026年标签仍在更新，公开利用数量可能被低估。", font=font(19), fill=COLORS["muted"])
    return save(img, filename)


def rule_scatter(filename):
    rules = pd.read_csv(DATA_PROCESSED / "association_rules_all_feature_only.csv")
    rules = rules.sort_values("lift", ascending=False).head(36)
    img, draw = base_chart("关联规则的支持度—置信度分布",
                           f"共有 {len(rules)} 条以工具为后件的特征规则；点面积表示提升度",
                           h=1080)
    left, right, top, bottom = 150, 420, 200, 140
    w, h = img.size
    pw, ph = w - left - right, h - top - bottom
    xmin, xmax = 0, 0.075
    ymin, ymax = 0.35, 1.05
    for i in range(4):
        y = top + ph - ph * i / 3
        draw.line([(left, y), (left + pw, y)], fill=COLORS["grid"], width=2)
        draw.text((left - 14, y), f"{ymin + (ymax - ymin) * i / 3:.2f}", font=font(22), fill=COLORS["muted"], anchor="rm")
    for i in range(4):
        x = left + pw * i / 3
        draw.line([(x, top), (x, top + ph)], fill=COLORS["grid"], width=2)
        draw.text((x, top + ph + 18), f"{xmin + (xmax - xmin) * i / 3:.1%}", font=font(22), fill=COLORS["muted"], anchor="ma")
    draw.text((left + pw / 2, h - 40), "支持度", font=font(25), fill=COLORS["muted"], anchor="ma")
    draw.text((50, top + ph / 2), "置信度", font=font(25), fill=COLORS["muted"], anchor="ma", direction=None) if False else None
    # vertical y label
    label_img = Image.new("RGBA", (300, 40), (255, 255, 255, 0))
    ld = ImageDraw.Draw(label_img)
    ld.text((150, 20), "置信度", font=font(25), fill=COLORS["muted"], anchor="mm")
    label_img = label_img.rotate(90, expand=True)
    img.paste(label_img, (38, int(top + ph / 2 - 150)), label_img)
    tool_colors = {
        "Exploit-DB Web": COLORS["teal"],
        "Exploit-DB 远程": COLORS["ochre"],
        "Exploit-DB DoS": COLORS["slate"],
        "Metasploit": COLORS["rose"],
        "Exploit-DB 硬件": COLORS["olive"],
        "Exploit-DB 本地": COLORS["purple"],
    }
    def xy(sup, conf):
        return left + (sup - xmin) / (xmax - xmin) * pw, top + ph - (conf - ymin) / (ymax - ymin) * ph
    for _, r in rules.iterrows():
        tool = r["consequent"].replace("工具:", "")
        x, y = xy(float(r["support"]), float(r["confidence"]))
        rad = 5 + min(12, math.sqrt(max(1.0, float(r["lift"]))) * 3)
        draw.ellipse([(x - rad, y - rad), (x + rad, y + rad)], fill=tool_colors.get(tool, COLORS["gray"]), outline="white", width=2)
    # annotate a few readable points
    anns = [
        ("CWE-79→Web", 0.042, 1.0, -150, -52),
        ("CWE-119→DoS", 0.067, 0.706, -150, -40),
    ]
    for text, sx, sy, dx, dy in anns:
        x, y = xy(sx, sy)
        draw.text((x + dx, y + dy), text, font=font(20), fill=COLORS["text"])
    # legend
    lx, ly = left + pw + 55, top + 20
    draw.text((lx, ly), "工具类", font=font(23, True), fill=COLORS["text"])
    for i, (tool, color) in enumerate(tool_colors.items()):
        yy = ly + 50 + i * 42
        draw.ellipse([(lx, yy), (lx + 18, yy + 18)], fill=color)
        draw.text((lx + 30, yy - 4), tool, font=font(20), fill=COLORS["text"])
    return save(img, filename)


def roc_figure(filename):
    img, draw = base_chart("三种模型的5折交叉验证ROC曲线",
                           "目标：2010—2023年CVE是否已有公开利用代码；验证折预测概率",
                           h=1100)
    left, right, top, bottom = 160, 680, 200, 140
    w, h = img.size
    pw, ph = w - left - right, h - top - bottom
    for i in range(6):
        x = left + pw * i / 5
        y = top + ph - ph * i / 5
        draw.line([(x, top), (x, top + ph)], fill=COLORS["grid"], width=2)
        draw.line([(left, y), (left + pw, y)], fill=COLORS["grid"], width=2)
        draw.text((x, top + ph + 16), f"{i / 5:.1f}", font=font(21), fill=COLORS["muted"], anchor="ma")
        draw.text((left - 16, y), f"{i / 5:.1f}", font=font(21), fill=COLORS["muted"], anchor="rm")
    draw.line([(left, top + ph), (left + pw, top)], fill="#A8ADB3", width=2)
    draw.text((left + pw / 2, h - 40), "假正率（FPR）", font=font(24), fill=COLORS["muted"], anchor="ma")
    draw.text((left - 20, top - 40), "真正率（TPR）", font=font(24), fill=COLORS["muted"], anchor="lm")
    models = [("logistic", "逻辑回归", COLORS["ochre"]), ("tree", "决策树", COLORS["slate"]), ("forest", "随机森林", COLORS["teal"])]
    for key, label, color in models:
        o = pd.read_csv(DATA_PROCESSED / f"oof_{key}.csv")
        y = o["y"].to_numpy()
        p = o["p"].to_numpy()
        order = np.argsort(-p)
        ys, ps = y[order], p[order]
        tps = np.cumsum(ys)
        fps = np.cumsum(1 - ys)
        pos, neg = ys.sum(), (1 - ys).sum()
        xs = np.concatenate([[0], fps / neg])
        yy = np.concatenate([[0], tps / pos])
        pts = [(left + ph * x, top + ph - ph * yv) for x, yv in zip(xs, yy)]
        draw.line(pts, fill=color, width=5)
        auc = roc_auc(y, p)
        ap = average_precision(y, p)
        idx = models.index((key, label, color))
        lx, ly = left + pw + 70, top + 30 + idx * 95
        draw.line([(lx, ly + 12), (lx + 55, ly + 12)], fill=color, width=6)
        draw.text((lx + 70, ly - 2), f"{label}  AUC={auc:.3f}", font=font(23), fill=COLORS["text"])
        draw.text((lx + 70, ly + 34), f"AP={ap:.3f}", font=font(19), fill=COLORS["muted"])
    return save(img, filename)


def metrics_figure(filename):
    cv = pd.read_csv(DATA_PROCESSED / "model_cv.csv")
    labels = {"logistic": "逻辑回归", "tree": "决策树", "forest": "随机森林"}
    names = cv["model"].map(labels).tolist()
    auc = cv["roc_auc"].tolist()
    ap = cv["average_precision"].tolist()
    img, draw = base_chart("三种模型的交叉验证指标对比",
                           "5折分层交叉验证，2010—2023年", h=900)
    left, right, top, bottom = 160, 100, 220, 170
    w, h = img.size
    # two panels
    for panel in range(2):
        pw = (w - left - right - 140) / 2
        px = left + panel * (pw + 140)
        ph = h - top - bottom
        vals = auc if panel == 0 else ap
        title = "ROC-AUC" if panel == 0 else "平均精度（AP）"
        draw.text((px, top - 48), title, font=font(25, True), fill=COLORS["text"])
        for i in range(5):
            y = top + ph - ph * i / 4
            draw.line([(px, y), (px + pw, y)], fill=COLORS["grid"], width=2)
            draw.text((px - 14, y), f"{i / 4:.2f}", font=font(19), fill=COLORS["muted"], anchor="rm")
        step = pw / 3
        barw = step * 0.45
        colors = [COLORS["ochre"], COLORS["slate"], COLORS["teal"]]
        for i, (name, val) in enumerate(zip(names, vals)):
            x = px + step * (i + 0.5)
            bh = ph * val
            draw.rounded_rectangle([(x - barw / 2, top + ph - bh), (x + barw / 2, top + ph)], radius=6, fill=colors[i])
            draw.text((x, top + ph - bh - 34), f"{val:.3f}", font=font(21), fill=COLORS["text"], anchor="ma")
            draw.text((x, top + ph + 18), name, font=font(21), fill=COLORS["muted"], anchor="ma")
        draw.line([(px, top + ph), (px + pw, top + ph)], fill="#A8ADB3", width=2)
    return save(img, filename)


def importance_figure(filename):
    fi = pd.read_csv(DATA_PROCESSED / "feature_importance.csv").head(15)
    mapping = {
        "cvss": "CVSS评分",
        "advisory_cve_count": "同公告CVE数",
        "advisory_count": "公告出现次数",
        "affected_product_count": "受影响产品数",
        "description_len": "描述长度",
        "web_keyword": "Web关键词",
        "remote_keyword": "远程关键词",
        "auth_keyword": "认证关键词",
        "dos_keyword": "DoS关键词",
        "rce_keyword": "代码执行关键词",
        "memory_keyword": "内存关键词",
    }
    labels = []
    for feat in fi["feature"]:
        if feat in mapping:
            labels.append(mapping[feat])
        elif "=" in feat:
            k, v = feat.split("=", 1)
            keymap = {"vendor": "厂商", "cwe": "CWE", "device_type": "设备", "sector": "行业",
                      "cvss_level": "严重性", "cwe_group": "CWE组", "attack_vector": "向量",
                      "privileges_required": "所需权限", "user_interaction": "用户交互"}
            labels.append(f"{keymap.get(k, k)}={v}")
        else:
            labels.append(feat)
    hbar(filename, labels, fi["importance"].tolist(),
         "随机森林特征重要性（前15项）",
         "基于基尼不纯度下降的平均值；CVSS、公告聚合特征与漏洞语义是最主要的信号",
         "平均重要性", fmt="{:.3f}", color=COLORS["teal"], height=920)


def draw_round_box(draw, xy, text, fill, border, title=None, title_size=26, body_size=23, pad=18):
    x0, y0, x1, y1 = xy
    draw.rounded_rectangle(xy, radius=16, fill=fill, outline=border, width=3)
    f_title = font(title_size, True)
    f_body = font(body_size)
    if title:
        draw.text(((x0 + x1) / 2, y0 + pad + title_size * 0.55), title, font=f_title, fill=COLORS["text"], anchor="mm")
        if text:
            lines = wrap(draw, text, f_body, x1 - x0 - 2 * pad)
            total_h = len(lines) * body_size * 1.25
            yy = y0 + pad + title_size + 18
            for line in lines:
                draw.text(((x0 + x1) / 2, yy), line, font=f_body, fill=COLORS["muted"], anchor="ma")
                yy += body_size * 1.25
    else:
        lines = wrap(draw, text, f_body, x1 - x0 - 2 * pad)
        total_h = len(lines) * body_size * 1.25
        yy = (y0 + y1) / 2 - total_h / 2
        for line in lines:
            draw.text(((x0 + x1) / 2, yy), line, font=f_body, fill=COLORS["text"], anchor="ma")
            yy += body_size * 1.25


def arrow(draw, p1, p2, color="#8F969E", width=4, head=16):
    x1, y1 = p1
    x2, y2 = p2
    draw.line([p1, p2], fill=color, width=width)
    angle = math.atan2(y2 - y1, x2 - x1)
    points = [
        (x2, y2),
        (x2 - head * math.cos(angle - math.pi / 7), y2 - head * math.sin(angle - math.pi / 7)),
        (x2 - head * math.cos(angle + math.pi / 7), y2 - head * math.sin(angle + math.pi / 7)),
    ]
    draw.polygon(points, fill=color)


def architecture_figure(filename):
    img, draw = base_chart("系统总体架构",
                           "数据、情报、模型与应用四层解耦，支持离线批量分析与在线预警卡生成", h=1240)
    # left labels
    layers = [
        ("应用层", 230, 190, COLORS["teal"], ["预警看板", "漏洞—工具匹配", "规则检索", "报表导出"]),
        ("关联与模型层", 470, 200, COLORS["ochre"], ["Apriori关联挖掘", "随机森林风险评分", "预警融合规则"]),
        ("情报画像层", 720, 200, COLORS["slate"], ["CVE画像", "攻击工具画像", "攻击事件画像"]),
        ("数据层", 970, 180, COLORS["olive"], ["ICS-CERT/CSAF公告", "Exploit-DB / MSF", "CISA KEV", "ATT&CK ICS"]),
    ]
    x0 = 275
    x1 = 1680
    for idx, (label, y, h, color, boxes) in enumerate(layers):
        draw.rounded_rectangle([(70, y), (240, y + h - 30)], radius=14, fill=color, outline=color)
        draw.text((155, y + (h - 30) / 2), label, font=font(22, True), fill="white", anchor="mm")
        # container
        draw.rounded_rectangle([(x0, y), (x1, y + h - 30)], radius=16, fill="#FBFCFC", outline="#D9DEE2", width=2)
        n = len(boxes)
        gap = 24
        bw = (x1 - x0 - gap * (n + 1)) / n
        for j, b in enumerate(boxes):
            bx = x0 + gap + j * (bw + gap)
            by = y + 24
            bh = h - 30 - 48
            draw.rounded_rectangle([(bx, by), (bx + bw, by + bh)], radius=12, fill="white", outline=color, width=3)
            # wrap box text
            lines = wrap(draw, b, font(22), bw - 24)
            yy = by + bh / 2 - len(lines) * 27 / 2
            for line in lines:
                draw.text((bx + bw / 2, yy), line, font=font(22), fill=COLORS["text"], anchor="ma")
                yy += 27
        if idx < len(layers) - 1:
            arrow(draw, (145, y + h - 28), (145, layers[idx + 1][1] - 18), color="#9AA4AD", width=4, head=14)
    # right vertical processing strip
    draw.rounded_rectangle([(1715, 210), (1770, 1110)], radius=10, fill="#F1F4F3")
    # rotated text
    strip = Image.new("RGBA", (900, 50), (255, 255, 255, 0))
    sd = ImageDraw.Draw(strip)
    sd.text((450, 25), "采集 · 清洗 · 特征 · 关联 · 预警", font=font(24), fill=COLORS["muted"], anchor="mm")
    strip = strip.rotate(90, expand=True)
    img.paste(strip, (1690, 350), strip)
    return save(img, filename)


def pipeline_figure(filename):
    img, draw = base_chart("数据采集与预处理流程",
                           "多源异构数据被转换为统一的CVE级情报表与工具标签", h=980)
    stages = [
        ("数据源", "ICS-CERT公告\nCSAF\nKEV\nExploit-DB/MSF\nATT&CK ICS", 70, 300, COLORS["olive"]),
        ("采集解析", "HTTP/文件读取\nCSAF JSON解析\nCVE/CWE抽取\n工具资源匹配", 430, 300, COLORS["teal"]),
        ("清洗对齐", "按CVE去重\n统一字段\n年份/厂商/设备\n缺失值标记", 790, 300, COLORS["slate"]),
        ("情报库", "CVE表\n公告表\n攻击事件表\n工具知识库", 1150, 300, COLORS["ochre"]),
        ("特征与模型", "特征矩阵\n事务表\n规则库\n风险分数", 1510, 250, COLORS["rose"]),
    ]
    y0, y1 = 300, 700
    for i, (title, body, x, w, color) in enumerate(stages):
        draw.rounded_rectangle([(x, y0), (x + w, y1)], radius=18, fill="white", outline=color, width=4)
        draw.rectangle([(x + 18, y0 + 26), (x + w - 18, y0 + 94)], fill=color)
        draw.text((x + w / 2, y0 + 58), title, font=font(30, True), fill="white", anchor="mm")
        lines = body.split("\n")
        yy = y0 + 140
        for line in lines:
            draw.text((x + 24, yy), line, font=font(23), fill=COLORS["text"])
            yy += 38
        if i < len(stages) - 1:
            arrow(draw, (x + w + 8, (y0 + y1) / 2), (stages[i + 1][2] - 16, (y0 + y1) / 2), color="#8D979F", width=5, head=20)
    # bottom notes
    draw.rounded_rectangle([(80, 780), (1770, 900)], radius=14, fill="#F7F9F8", outline="#DDE4E1", width=2)
    draw.text((110, 800), "关键产物：13 127个CVE的画像表、4 164条公告记录、360个含公开利用工具的CVE、11个ATT&CK ICS事件。",
              font=font(25), fill=COLORS["text"])
    draw.text((110, 848), "工具匹配同时保留“实证”和“推断”证据级别，避免将候选工具等同于已发生的攻击。",
              font=font(22), fill=COLORS["muted"])
    return save(img, filename)


def workflow_figure(filename):
    img, draw = base_chart("Apriori关联分析与风险预警流程",
                           "关联规则负责“工具匹配与解释”，随机森林负责“利用风险排序”", h=1050)
    # top Apriori lane
    draw.text((110, 190), "A. 关联规则挖掘", font=font(28, True), fill=COLORS["text"])
    steps = [
        ("事务构造", "漏洞/公告 → 设备、厂商\nCWE、严重性、工具", 110, 420),
        ("频繁项集", "Apriori逐层剪枝\nmin_support=2%", 590, 380),
        ("规则生成", "工具为后件\nconfidence、lift", 1030, 380),
        ("规则筛选", "min_conf=0.45\nmin_lift=1.2", 1470, 300),
    ]
    y0, y1 = 245, 475
    for i, (title, body, x, w) in enumerate(steps):
        draw.rounded_rectangle([(x, y0), (x + w, y1)], radius=16, fill=COLORS["teal_light"], outline=COLORS["teal"], width=3)
        draw.text((x + 24, y0 + 22), title, font=font(27, True), fill=COLORS["text"])
        for j, line in enumerate(body.split("\n")):
            draw.text((x + 24, y0 + 78 + j * 34), line, font=font(21), fill=COLORS["muted"])
        if i < len(steps) - 1:
            arrow(draw, (x + w + 8, (y0 + y1) / 2), (steps[i + 1][2] - 14, (y0 + y1) / 2), head=16)
    # lower risk lane
    draw.text((110, 590), "B. 监督预警模型", font=font(28, True), fill=COLORS["text"])
    steps2 = [
        ("特征向量", "CVSS、CWE、厂商、设备、行业\n关键词与公告聚合特征", 110, 420),
        ("模型训练", "逻辑回归 / 决策树\n随机森林", 590, 380),
        ("风险评分", "公开利用代码预测\n概率与分位阈值", 1030, 380),
        ("预警等级", "结合KEV在野证据\n生成红/橙/黄/蓝", 1470, 300),
    ]
    y0b, y1b = 645, 875
    for i, (title, body, x, w) in enumerate(steps2):
        draw.rounded_rectangle([(x, y0b), (x + w, y1b)], radius=16, fill=COLORS["ochre_light"], outline=COLORS["ochre"], width=3)
        draw.text((x + 24, y0b + 22), title, font=font(27, True), fill=COLORS["text"])
        for j, line in enumerate(body.split("\n")):
            draw.text((x + 24, y0b + 78 + j * 34), line, font=font(21), fill=COLORS["muted"])
        if i < len(steps2) - 1:
            arrow(draw, (x + w + 8, (y0b + y1b) / 2), (steps2[i + 1][2] - 14, (y0b + y1b) / 2), head=16)
    # combine to output
    arrow(draw, (1620, 485), (1620, 635), color="#8D979F", width=5, head=20)
    draw.rounded_rectangle([(1180, 930), (1760, 1000)], radius=14, fill=COLORS["slate_light"], outline=COLORS["slate"], width=3)
    draw.text((1470, 965), "预警卡：CVE、风险等级、工具建议、证据", font=font(24, True), fill=COLORS["text"], anchor="mm")
    arrow(draw, (1620, 885), (1620, 930), color="#8D979F", width=5, head=18)
    return save(img, filename)


def main():
    yearly_figure("fig3_1_yearly.png")
    hbar("fig3_2_device.png",
         [str(x) for x in pd.read_csv(DATA_PROCESSED / "device_stats.csv")["device_type"].tolist()],
         pd.read_csv(DATA_PROCESSED / "device_stats.csv")["count"].tolist(),
         "CVE的设备类型分布",
         "按公告标题与产品关键词归类；保留“其他”以体现归类不确定性",
         "CVE数量", color=COLORS["teal"], height=860)
    cwe = pd.read_csv(DATA_PROCESSED / "cwe_stats.csv").head(10)
    hbar("fig3_3_cwe.png", cwe["cwe"].tolist(), cwe["count"].tolist(),
         "数量最多的10类CWE漏洞",
         "以CISA ICS公告中每项漏洞的主CWE计", "CVE数量",
         color=COLORS["slate"], height=840)
    rule_scatter("fig3_4_rules.png")
    roc_figure("fig3_5_roc.png")
    metrics_figure("fig3_6_metrics.png")
    importance_figure("fig3_7_importance.png")
    architecture_figure("fig2_1_architecture.png")
    pipeline_figure("fig2_2_pipeline.png")
    workflow_figure("fig2_3_workflow.png")


if __name__ == "__main__":
    main()
