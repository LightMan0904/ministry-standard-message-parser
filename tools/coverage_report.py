"""Regenerate docs/coverage.json and docs/覆盖矩阵.md from the live registry.

Run from the project root:  python -B tools/coverage_report.py
This is a documentation/maintenance helper, not a runtime dependency.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from msgcheck.engine import DIRECTORY_ONLY_2019  # noqa: E402
from msgcheck.jt1078.signaling import EXTENSIONS  # noqa: E402
from msgcheck.jt808.schemas import REGISTRY  # noqa: E402

# Appendix B named IDs, kept explicitly so a missing decoder cannot silently
# shrink the denominator.  2013 reference: 65 named IDs.
CATALOG_2013 = frozenset({
    0x0001, 0x8001, 0x0002, 0x0003, 0x8003, 0x0100, 0x8100, 0x0102, 0x8103,
    0x8104, 0x8106, 0x0104, 0x8105, 0x8107, 0x0107, 0x8108, 0x0108,
    0x0200, 0x8201, 0x0201, 0x8202, 0x8203,
    0x8300, 0x8301, 0x0301, 0x8302, 0x0302, 0x8303, 0x0303, 0x8304,
    0x8400, 0x8401, 0x8500, 0x0500,
    0x8600, 0x8601, 0x8602, 0x8603, 0x8604, 0x8605, 0x8606, 0x8607,
    0x8700, 0x0700, 0x8701, 0x0701, 0x0702, 0x8702, 0x0704, 0x0705,
    0x0800, 0x0801, 0x8800, 0x8801, 0x0805, 0x8802, 0x0802, 0x8803,
    0x8804, 0x8805,
    0x8900, 0x0900, 0x0901, 0x8A00, 0x0A00,
})
# The six new IDs in the 2019 appendix.
NEW_2019 = frozenset({0x0004, 0x8004, 0x0005, 0x8204, 0x8608, 0x0608})
CATALOG_2019 = CATALOG_2013 | NEW_2019
CATALOG_1078 = frozenset({
    0x9003, 0x1003, 0x1005, 0x9101, 0x9102, 0x9105, 0x9205, 0x1205,
    0x9201, 0x9202, 0x9206, 0x1206, 0x9207,
    0x9301, 0x9302, 0x9303, 0x9304, 0x9305, 0x9306,
})

PARTIAL_BY_DESIGN = {
    ("2013", 0x8003): "重传总数宽度/偏移原文冲突；只解原始流水WORD，余下raw待确认",
    ("2013", 0x0107): "终端ID后字段锚点冲突；只解无争议前缀，余下raw待确认",
    ("2019", 0x0102): "鉴权体长度/IMEI/版本号位置冲突；整段原样待确认",
    ("2019", 0x8800): "仅4B媒体ID无重传列表时full；带重传列表时元素宽度未定，余下raw待确认",
}

NESTED_RAW = {
    ("2013", 0x0500): "外层应答流水+完整位置体；位置体作为原始字节保留，未拆TLV",
    ("2019", 0x0500): "外层应答流水+完整位置体；位置体作为原始字节保留，未拆TLV",
}

INNER_OPAQUE = {
    0x8700: "GB/T 19056数据块原始保留", 0x0700: "GB/T 19056数据块原始保留",
    0x8701: "GB/T 19056数据块原始保留", 0x0701: "运单内部原始保留",
    0x0901: "Gzip压缩体不解压", 0x8900: "透传内容原始保留",
    0x0900: "透传内容原始保留", 0x8A00: "公钥材料仅字段化，不做加解密",
    0x0A00: "公钥材料仅字段化，不做加解密",
    0x0801: "媒体包opaque", 0x0802: "仅位置基本信息28B，不含附加TLV",
}

TEST_MODULE = {
    "admin": "tests.test_schemas_admin", "params": "tests.test_schemas_params",
    "location": "tests.test_schemas_location", "control": "tests.test_schemas_control",
    "areas": "tests.test_schemas_areas", "data": "tests.test_schemas_data",
    "media": "tests.test_schemas_media", "region_query": "tests.test_schemas_region_query",
}

OWNER_BY_ID = {}
for _family, _ids in {
    "control": (0x0301, 0x0302, 0x0303, 0x0500, 0x8300, 0x8301, 0x8302,
                0x8303, 0x8304, 0x8400, 0x8401, 0x8500),
    "data": (0x0700, 0x0701, 0x0702, 0x0705, 0x8700, 0x8701, 0x8702,
             0x0900, 0x0901, 0x8900, 0x0A00, 0x8A00),
    "media": (0x0800, 0x0801, 0x0802, 0x0805, 0x8800, 0x8801, 0x8802,
              0x8803, 0x8804, 0x8805),
}.items():
    for _mid in _ids:
        OWNER_BY_ID[_mid] = _family


def direction(mid: int) -> str:
    return "终端→平台" if mid < 0x8000 else "平台→终端"


def build():
    entries = []
    for (version, mid), schema_obj in sorted(REGISTRY.items()):
        owner_module = schema_obj.module or schema_obj.__module__
        module = owner_module.rsplit(".", 1)[-1]
        if module not in TEST_MODULE:
            module = OWNER_BY_ID.get(mid, module)
        status = "partial_pending" if (version, mid) in PARTIAL_BY_DESIGN else "implemented"
        notes = []
        if (version, mid) in PARTIAL_BY_DESIGN:
            notes.append(PARTIAL_BY_DESIGN[(version, mid)])
        if (version, mid) in NESTED_RAW:
            notes.append(NESTED_RAW[(version, mid)])
        if mid in INNER_OPAQUE and version in ("2013", "2019"):
            notes.append(INNER_OPAQUE[mid])
        if version == "2019" and mid == 0x0705:
            notes.append("表69已修正@7；可完整解码")
        if (version, mid) in {
            ("2013", 0x0200), ("2013", 0x0201), ("2013", 0x0704), ("2019", 0x0704),
            ("2013", 0x0705), ("2013", 0x0805), ("2019", 0x0805),
            ("2019", 0x0107), ("2013", 0x8401), ("2019", 0x8401), ("2019", 0x0608),
        }:
            notes.append("含已登记的非致命勘误解释提示；具体见测试")
        entries.append({
            "protocol": "jt808", "version": version, "schema_version": version,
            "message_id": f"0x{mid:04X}", "name": schema_obj.name,
            "direction": direction(mid), "profile": "core",
            "status": status, "notes": "；".join(notes),
            "test_module": TEST_MODULE.get(module, ""), "implementation": module,
        })
    for mid, name in sorted(DIRECTORY_ONLY_2019.items()):
        entries.append({
            "protocol": "jt808", "version": "2019", "message_id": f"0x{mid:04X}",
            "name": name, "direction": direction(mid), "profile": "core",
            "status": "directory_only_no_definition", "notes": "附录目录仍列，2019正文无数据格式；不生成解码器",
            "test_module": "tests.test_profiles", "implementation": "",
        })
    for mid, schema_obj in sorted(EXTENSIONS.items()):
        entries.append({
            "protocol": "jt1078-draft", "version": "2016-draft", "message_id": f"0x{mid:04X}",
            "name": schema_obj.name, "direction": direction(mid),
            "profile": "jt1078-signal", "status": "implemented_reference",
            "notes": "报批稿参考，非正式标准符合性；auto 默认对核心未收录 ID 回退启用，--profile jt1078-signal 显式全量启用",
            "test_module": "tests.test_jt1078_signaling", "implementation": "signaling",
        })
    return entries


def validate(entries):
    problems = []
    reg2013 = {int(e["message_id"], 16) for e in entries if e["protocol"] == "jt808" and e["version"] == "2013"}
    reg2019 = {int(e["message_id"], 16) for e in entries if e["protocol"] == "jt808" and e["version"] == "2019"}
    ext = {int(e["message_id"], 16) for e in entries if e["protocol"] == "jt1078-draft"}
    if reg2013 != CATALOG_2013:
        problems.append(f"2013 missing={sorted(CATALOG_2013-reg2013)} extra={sorted(reg2013-CATALOG_2013)}")
    if reg2019 != CATALOG_2019:
        problems.append(f"2019 missing={sorted(CATALOG_2019-reg2019)} extra={sorted(reg2019-CATALOG_2019)}")
    if ext != CATALOG_1078:
        problems.append(f"1078 missing={sorted(CATALOG_1078-ext)} extra={sorted(ext-CATALOG_1078)}")
    return problems


def markdown(entries):
    counts = {
        "2013 registered": sum(e["protocol"] == "jt808" and e["version"] == "2013" for e in entries),
        "2019 registered": sum(e["protocol"] == "jt808" and e["version"] == "2019" for e in entries),
        "2019 directory-only": sum(e["status"] == "directory_only_no_definition" for e in entries),
        "1078 draft extensions": sum(e["protocol"] == "jt1078-draft" for e in entries),
    }
    lines = [
        "# 覆盖矩阵（由注册表生成）",
        "",
        "生成命令：`python -B tools/coverage_report.py`。机器可读版本见 [coverage.json](coverage.json)。",
        "",
        "覆盖口径是“目录处置 + 测试追溯”，不是宣称每条消息的所有可选字段都经真实设备验证。"
        "状态 `implemented` 表示正常且满足已确认规则的输入可 `full`；`partial_pending` 表示规范冲突部分按设计保持原始、不会判 `full`；"
        "`directory_only_no_definition` 表示2019仍列目录但正文已无数据格式；`implemented_reference` 表示仅报批稿参考信令档。",
        "",
        "| 统计 | 数量 |",
        "|---|---:|",
    ]
    for key, value in counts.items():
        lines.append(f"| {key} | {value} |")
    lines += [
        "",
        "- JT/T 808 两个版本合计注册 **%d** 项（2013参考版65；2019已定义/可解码64 + 仅目录7 = 71具名）。" % (counts["2013 registered"] + counts["2019 registered"]),
        "- 1078参考档独立注册 **%d** 个终端↔平台新消息；另有 `0x8103` 七个参数与 `0x0200` 视频报警等扩展 hook，不计入新消息总数。" % counts["1078 draft extensions"],
        "- 保留范围/厂商范围不注册固定体，始终保留原始体并给 `unsupported`；加密体同样不尝试解密。",
        "",
        "## JT/T 808-2013 参考版（旧版头）",
        "",
        "| 消息ID | 名称 | 方向 | 实现状态 | 测试模块 | 备注 |",
        "|---|---|---|---|---|---|",
    ]
    for e in entries:
        if e["protocol"] == "jt808" and e["version"] == "2013":
            lines.append(f"| {e['message_id']} | {e['name']} | {e['direction']} | {e['status']} | `{e['test_module']}` | {e['notes']} |")
    lines += ["", "## JT/T 808-2019", "", "| 消息ID | 名称 | 方向 | 实现状态 | 测试模块 | 备注 |", "|---|---|---|---|---|---|"]
    for e in entries:
        if e["protocol"] == "jt808" and e["version"] == "2019":
            lines.append(f"| {e['message_id']} | {e['name']} | {e['direction']} | {e['status']} | `{e['test_module']}` | {e['notes']} |")
    lines += ["", "## JT/T 1078 报批稿参考信令档（仅 `--profile jt1078-signal`）", "", "| 消息ID | 参考名称 | 方向 | 状态 | 测试模块 | 备注 |", "|---|---|---|---|---|---|"]
    for e in entries:
        if e["protocol"] == "jt1078-draft":
            lines.append(f"| {e['message_id']} | {e['name']} | {e['direction']} | {e['status']} | `{e['test_module']}` | {e['notes']} |")
    lines += [
        "", "## 覆盖缺口与待确认",
        "",
        "- 无未登记的终端—平台目录ID；覆盖完整性由 `tests.test_coverage` 与 `tools/coverage_report.py` 同时断言，缺一项会失败。",
        "- 在编目层面全覆盖不等于每字段符合正式标准：`partial_pending` 项、2019+1078试验组合、报批稿歧义必须继续保留标签；见协议基线与台账。",
        "- 不包含：808外设附录A、809平台间、苏标/主动安全、其他行标/厂商私有扩展、1078媒体表18/RTP/RTMP类媒体、FTP文件内容、HTTP、短信唤醒。",
        "- 未做真机互操作认证；当前验证为规范/参考稿驱动的合成向量、生成式截断与畸形输入测试。",
    ]
    return "\n".join(lines) + "\n"


def main():
    entries = build()
    problems = validate(entries)
    if problems:
        for p in problems:
            print("COVERAGE PROBLEM:", p)
        return 1
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "coverage.json").write_text(json.dumps({
        "schema_version": 1, "generated_by": "tools/coverage_report.py",
        "counts": {
            "jt808_2013_registered": sum(e["protocol"] == "jt808" and e["version"] == "2013" for e in entries),
            "jt808_2019_registered": sum(e["protocol"] == "jt808" and e["version"] == "2019" for e in entries),
            "jt808_2019_directory_only": sum(e["status"] == "directory_only_no_definition" for e in entries),
            "jt1078_reference_extensions": sum(e["protocol"] == "jt1078-draft" for e in entries),
        },
        "entries": entries,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (docs / "覆盖矩阵.md").write_text(markdown(entries), encoding="utf-8")
    stats = {
        "2013": sum(e["protocol"] == "jt808" and e["version"] == "2013" for e in entries),
        "2019": sum(e["protocol"] == "jt808" and e["version"] == "2019" for e in entries),
        "1078_ext": sum(e["protocol"] == "jt1078-draft" for e in entries),
    }
    print("coverage OK:", stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
