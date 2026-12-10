from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import urllib.request

URL_FILE = Path("url.txt")
LOCAL_CONFIG_FILE = Path("config.lcf")
OUTPUT_FILE = Path("mm.lcf")

# Loon 完整配置标准区块顺序
SECTION_ORDER = [
    "General",
    "Proxy",
    "Remote Proxy",
    "Remote Filter",
    "Proxy Group",
    "Proxy Chain",
    "Rule",
    "Remote Rule",
    "Host",
    "Rewrite",
    "Script",
    "Remote Script",
    "Plugin",
    "MITM",
]

# 大小写不敏感映射 -> 标准区块名
SECTION_MAP = {name.lower(): name for name in SECTION_ORDER}

# 按 key 覆盖去重的区块（等号左侧唯一）
KV_OVERWRITE_SECTIONS = {"General", "Remote Filter", "Proxy Group", "Host", "MITM"}


def fetch_text(url: str, timeout: int = 25) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Loon-Config-Merger)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_sections(raw_text: str) -> dict[str, list[str]]:
    """解析完整或部分 Loon 配置，返回 {标准区块名: [有效行...]}"""
    result: dict[str, list[str]] = {name: [] for name in SECTION_ORDER}
    current_section: str | None = None

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # 匹配 [Section]
        sec_match = re.match(r"^\[([^\]]+)\]$", line)
        if sec_match:
            sec_key = sec_match.group(1).strip().lower()
            current_section = SECTION_MAP.get(sec_key)
            continue

        # 跳过文件头注释或纯注释行
        if line.startswith(("#", "//", ";")):
            continue

        # 如果没有遇到任何 [Section] 头（纯片段），按行特征归类
        if current_section is None:
            if re.match(
                r"^[A-Za-z0-9_-]+\s*=\s*(select|url-test|fallback|load-balance|ssid)\b",
                line,
                re.I,
            ):
                current_section = "Proxy Group"
            elif re.match(
                r"^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-SET|IP-CIDR|IP-CIDR6|IP-ASN|GEOIP|USER-AGENT|URL-REGEX|AND|OR|NOT|RULE-SET|DEST-PORT|SRC-PORT|SRC-IP-CIDR|PROTOCOL|FINAL)\b",
                line,
                re.I,
            ):
                current_section = "Rule"
            elif ".plugin" in line.lower():
                current_section = "Plugin"
            elif ".lsr" in line.lower():
                current_section = "Remote Rule"
            else:
                continue

        # 清理行尾注释（仅匹配空白后的注释，避免误伤 URL 中的 //）
        cleaned = re.sub(r"\s+(?:#|//).*$", "", line).strip()
        if cleaned:
            result[current_section].append(cleaned)

    return result


def merge_kv_lines(lines: list[str]) -> list[str]:
    """等号左侧 key 去重，后者覆盖前者，保持首次出现的顺序位置"""
    order: list[str] = []
    kv_map: dict[str, str] = {}

    for line in lines:
        if "=" not in line:
            if line not in kv_map:
                order.append(line)
                kv_map[line] = line
            continue
        key, val = line.split("=", 1)
        k = key.strip()
        formatted = f"{k} = {val.strip()}"
        if k not in kv_map:
            order.append(k)
        kv_map[k] = formatted

    return [kv_map[k] for k in order]


def merge_list_lines(lines: list[str]) -> list[str]:
    """按整行去重，保持首次出现顺序"""
    seen: set[str] = set()
    merged: list[str] = []
    for line in lines:
        if line not in seen:
            seen.add(line)
            merged.append(line)
    return merged


def load_urls(url_file: Path) -> list[str]:
    if not url_file.exists():
        return []
    urls: list[str] = []
    for raw in url_file.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        urls.append(s)
    return urls


def add_parsed_to_collected(
    parsed: dict[str, list[str]], collected: dict[str, list[str]]
) -> None:
    for sec in SECTION_ORDER:
        collected[sec].extend(parsed[sec])


def main() -> None:
    urls = load_urls(URL_FILE)
    collected: dict[str, list[str]] = {name: [] for name in SECTION_ORDER}
    ok_count = 0
    has_local = False

    # 1. 先拉取并合并 url.txt 中的远程源
    for url in urls:
        try:
            text = fetch_text(url)
            add_parsed_to_collected(parse_sections(text), collected)
            ok_count += 1
            print(f"[OK] {url}")
        except Exception as exc:
            print(f"[WARN] 拉取失败 {url}: {exc}")

    # 2. 再合并根目录的 config.lcf（后合并优先级更高，可覆盖远程同名项）
    if LOCAL_CONFIG_FILE.exists():
        local_text = LOCAL_CONFIG_FILE.read_text(encoding="utf-8")
        add_parsed_to_collected(parse_sections(local_text), collected)
        has_local = True
        print(f"[OK] 本地文件 {LOCAL_CONFIG_FILE}")
    else:
        print(f"[INFO] 未找到本地 {LOCAL_CONFIG_FILE}，跳过")

    cst_now = datetime.now(timezone(timedelta(hours=8))).strftime(
        "%Y-%m-%d %H:%M:%S CST"
    )
    out_parts: list[str] = [
        "# Loon Merged Configuration (mm.lcf)",
        f"# Updated: {cst_now}",
        f"# Remote Sources: {ok_count}/{len(urls)} | Local config.lcf: {'yes' if has_local else 'no'}",
        "",
    ]

    total_lines = 0
    for sec in SECTION_ORDER:
        raw_items = collected[sec]
        if sec in KV_OVERWRITE_SECTIONS:
            final_items = merge_kv_lines(raw_items)
        else:
            final_items = merge_list_lines(raw_items)

        total_lines += len(final_items)
        out_parts.append(f"[{sec}]")
        out_parts.extend(final_items)
        out_parts.append("")

    OUTPUT_FILE.write_text("\n".join(out_parts).strip() + "\n", encoding="utf-8")
    print(f"[DONE] 已生成 {OUTPUT_FILE}，共 {total_lines} 条配置项。")


if __name__ == "__main__":
    main()
