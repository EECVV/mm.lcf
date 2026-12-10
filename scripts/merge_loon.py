from datetime import datetime, timezone, timedelta
from pathlib import Path
import re
import urllib.request

URL_FILE = Path("url.txt")
OUTPUT_FILE = Path("mm.lcf")

# 常见的 Loon 规则前缀
RULE_PREFIXES = (
    "DOMAIN,",
    "DOMAIN-SUFFIX,",
    "DOMAIN-KEYWORD,",
    "DOMAIN-SET,",
    "IP-CIDR,",
    "IP-CIDR6,",
    "IP-ASN,",
    "GEOIP,",
    "USER-AGENT,",
    "URL-REGEX,",
    "AND,",
    "OR,",
    "NOT,",
    "RULE-SET,",
    "DEST-PORT,",
    "SRC-PORT,",
    "SRC-IP-CIDR,",
    "PROTOCOL,",
)


def fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Loon-Rule-Merger)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def clean_rule_line(line: str) -> str | None:
    s = line.strip()
    if not s or s.startswith(("#", "//", ";", "[")):
        return None

    # 去掉行尾注释（如 " ,DIRECT // 注释" 或 " ,DIRECT # 注释"）
    s = re.sub(r"\s+(?:#|//).*$", "", s).strip()
    if not s:
        return None

    # 兼容带前缀的写法，例如 "RULE = DOMAIN-SUFFIX,example.com,PROXY"
    if re.match(r"^(?:RULE|HOST)\s*=\s*", s, flags=re.IGNORECASE):
        s = re.sub(r"^(?:RULE|HOST)\s*=\s*", "", s, flags=re.IGNORECASE).strip()

    return s


def extract_rules(raw_text: str) -> list[str]:
    lines = raw_text.splitlines()
    has_sections = any(re.match(r"^\s*\[[^\]]+\]\s*$", ln) for ln in lines)

    rules: list[str] = []
    if has_sections:
        in_rule_section = False
        for ln in lines:
            sec_match = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
            if sec_match:
                section_name = sec_match.group(1).strip().lower()
                in_rule_section = section_name == "rule"
                continue
            if in_rule_section:
                cleaned = clean_rule_line(ln)
                if cleaned:
                    rules.append(cleaned)
    else:
        for ln in lines:
            cleaned = clean_rule_line(ln)
            if cleaned and (
                cleaned.upper().startswith(RULE_PREFIXES) or "," in cleaned
            ):
                rules.append(cleaned)

    return rules


def load_urls(url_file: Path) -> list[str]:
    if not url_file.exists():
        raise FileNotFoundError(f"未找到 {url_file}")
    urls: list[str] = []
    for ln in url_file.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        urls.append(s)
    return urls


def main() -> None:
    urls = load_urls(URL_FILE)
    seen: set[str] = set()
    merged_rules: list[str] = []
    success_count = 0

    for url in urls:
        try:
            content = fetch_text(url)
            extracted = extract_rules(content)
            for rule in extracted:
                if rule not in seen:
                    seen.add(rule)
                    merged_rules.append(rule)
            success_count += 1
            print(f"[OK] {url} -> 提取 {len(extracted)} 条")
        except Exception as exc:
            print(f"[WARN] 拉取失败 {url}: {exc}")

    cst_now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S CST")
    header = [
        f"# Merged Loon Rules (mm.lcf)",
        f"# Updated: {cst_now}",
        f"# Sources: {success_count}/{len(urls)} | Total Rules: {len(merged_rules)}",
        "",
        "[Rule]",
    ]
    output_content = "\n".join(header + merged_rules) + "\n"
    OUTPUT_FILE.write_text(output_content, encoding="utf-8")
    print(f"[DONE] 已写入 {OUTPUT_FILE}，共 {len(merged_rules)} 条去重规则。")


if __name__ == "__main__":
    main()
