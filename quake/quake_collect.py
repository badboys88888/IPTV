#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Quake cookie 版 IPTV 匹配:
1. m3u/txt 里当前源能播 -> 不换
2. 当前源坏了 -> 先测 quake/ips_<省>.txt 里保存的域名/IP
3. txt 里也没有能播的 -> 用 QUAKE_COOKIE 网页接口搜索(不扣积分)
4. 搜到的域名/IP 去重存回 txt, 下次先用 txt
5. 找到能播的 -> 替换对应分组 m3u/txt
API 已停用(每条扣1积分), 只用 cookie。
"""
import ipaddress, json, os, re, socket, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if not (ROOT / "config.json").exists():
    ROOT = Path.cwd()
POOL_DIR = ROOT / "quake"
POOL_DIR.mkdir(exist_ok=True)
COOKIE = os.getenv("QUAKE_COOKIE", "")
def _normalize_cookie(raw):
    raw = (raw or "").strip()
    if "\t" in raw or "\n" in raw:
        pairs = []
        for line in raw.splitlines():
            parts = line.strip().split()
            if len(parts) >= 7 and parts[0].startswith(".") or (len(parts) >= 7 and "360" in parts[0]):
                pairs.append(f"{parts[5]}={parts[6]}")
        if pairs:
            return "; ".join(pairs)
    return raw.replace("\n", "; ").strip("; ")
COOKIE = _normalize_cookie(COOKIE)
print(f"QUAKE_COOKIE 已载入: 长度{len(COOKIE)}, cookie个数{COOKIE.count('=')}", flush=True)
USED = set()
SEARCH_CACHE = {}

PROV_CAT = {"四川":"sciptv","北京":"bjiptv","重庆":"cqiptv","福建":"fjiptv","广东":"gdiptv",
"广西":"gxiptv","贵州":"gziptv","湖北":"hbiptv","河北":"hebiptv","河南":"henaniptv",
"湖南":"hniptv","江苏":"jsiptv","江西":"jxiptv","内蒙古":"nmiptv","山东":"sdiptv",
"上海":"shiptv","陕西":"shxiptv","山西":"sxiptv","天津":"tjiptv","新疆":"xjiptv",
"云南":"yniptv","浙江":"zjiptv","辽宁":"lniptv"}
COUNTRY = {"CH":"Switzerland","KR":"Korea","CN":"China","JP":"Japan","US":"United States",
"SG":"Singapore","DE":"Germany","HK":"Hongkong","TW":"Taiwan"}

def log(*a):
    print(*a, flush=True)

# ---------- Quake cookie 搜索 ----------
def is_ip_entry(entry):
    try:
        ipaddress.ip_address(entry.rsplit(":", 1)[0].strip("[]"))
        return True
    except ValueError:
        return False


# 已知反解域名: 内嵌 IP 是倒序的 (实测 DNS 核对)
_REVERSED_DOTTED_SUFFIXES = (".bc.googleusercontent.com", ".host.secureserver.net",
                             ".clients.your-server.de", ".in-addr.arpa")
_REVERSED_DASHED_SUFFIXES = (".static.solidrdns.com",)
# Cloudflare 代理网段: 域名解析到这里说明走 CF 代理, IP 是 CF 边缘不是源站, 转 IP 无意义
_CF_NETS = [ipaddress.ip_network(n) for n in (
    "103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","104.16.0.0/13",
    "104.24.0.0/14","108.162.192.0/18","131.0.72.0/22","141.101.64.0/18",
    "162.158.0.0/15","172.64.0.0/13","173.245.48.0/20","188.114.96.0/20",
    "190.93.240.0/20","197.234.240.0/22","198.41.128.0/17")]

def _valid_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)

def _embedded_ip(host):
    """从云厂商反解域名里抠内嵌 IP。注意方向: googleusercontent/secureserver/
    your-server/solidrdns/in-addr.arpa 是倒序, 其余 (amazonaws/vultr/16clouds/
    colocrossing/elastic-ssl/sslip/linode/hwclouds...) 是正序。抠不到返回 None。"""
    h = host.strip().lower().rstrip(".")
    m = re.match(r"^static\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.", h)
    if m:  # static.<倒序IP>.clients.your-server.de 等
        return _valid_ip(".".join(reversed(m.groups())))
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\..+)$", h)
    if m:
        octets, suffix = m.groups()[:4], m.group(5)
        if suffix in _REVERSED_DOTTED_SUFFIXES or suffix.endswith(_REVERSED_DOTTED_SUFFIXES):
            return _valid_ip(".".join(reversed(octets)))
        return _valid_ip(".".join(octets))  # vultrusercontent/16clouds/servers.guru 正序
    # 虚线内嵌: ec2-1-2-3-4 / ecs-1-2-3-4 / 1-2-3-4-host / ip-1-2-3-4 / cm1-2-3-4 等
    m = re.search(r"(?<![\d.])(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?!\d|-\d)", h)
    if m:
        if h.endswith(_REVERSED_DASHED_SUFFIXES):
            return _valid_ip(".".join(reversed(m.groups())))
        return _valid_ip(".".join(m.groups()))
    return None

def host_to_ip(host, resolve=True):
    """域名 -> IP。先抠内嵌 IP (云厂商反解名 DNS 经常是假的, 如 vultr 全解析
    127.0.0.1), 抠不到再 DNS 解析; 解析到 CF 代理网段/内网的不要 (转了也是垃圾)。"""
    host = str(host or "").strip().strip("[]").rstrip(".")
    if not host:
        return None
    ip = _valid_ip(host)
    if ip:
        return ip
    ip = _embedded_ip(host)
    if ip:
        return ip
    if not resolve:
        return None
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    for info in infos:
        ip = _valid_ip(info[4][0])
        if ip and not any(ipaddress.ip_address(ip) in net for net in _CF_NETS):
            return ip
    return None

def entry_to_ip(entry, resolve=True):
    """'host:port' -> 'ip:port', 转不了返回 None。"""
    entry = str(entry or "").strip()
    if ":" not in entry:
        return None
    host, port = entry.rsplit(":", 1)
    if not port.isdigit():
        return None
    ip = host_to_ip(host, resolve=resolve)
    return f"{ip}:{port}" if ip else None

def quake_search(query, size=20, ip_only=False):
    cache_key = (query, ip_only)
    if cache_key in SEARCH_CACHE:
        return SEARCH_CACHE[cache_key]
    out = []
    if not COOKIE:
        log("  没设 QUAKE_COOKIE, 跳过搜索")
        SEARCH_CACHE[cache_key] = out
        return out
    try:
        req = urllib.request.Request(
            "https://quake.360.net/api/search/query_string/quake_service",
            data=json.dumps({"query": query, "start": 0, "size": size, "latest": True,
                             "ignore_cache": False, "shortcuts": [],
                             "device": {"device_type": "pc", "os": "Windows", "os_version": "10",
                                        "language": "zh-CN", "network": "", "browser_info": "Chrome",
                                        "fingerprint": "", "user_agent": "Mozilla/5.0",
                                        "date": "", "UUID": ""}}).encode(),
            headers={"Content-Type": "application/json", "Cookie": COOKIE,
                     "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
                     "Referer": "https://quake.360.net/quake/"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "ignore")
            print(f"  Quake接口 HTTP {resp.status}, 返回前200字: {body[:200]}", flush=True)
            d = json.loads(body)
        items = d.get("data") or []
        if isinstance(items, dict):
            items = items.get("list") or items.get("data") or []
        for x in items:
            svc = x.get("service") or {}
            loc = x.get("location") or {}
            h = x.get("hostname") or svc.get("hostname") or loc.get("hostname")
            ip = x.get("ip") or svc.get("ip") or loc.get("ip")
            port = x.get("port") or svc.get("port") or loc.get("port")
            if port and (h or ip):
                if ip_only:
                    # 只要 IP: 优先 Quake 给的 ip 字段, 没有就把 hostname 转 IP, 不直接丢
                    entry = entry_to_ip(f"{ip}:{port}") if ip else None
                    if entry is None and h and "*" not in h:
                        entry = entry_to_ip(f"{h}:{port}")
                    if entry:
                        out.append(entry)
                elif h and "*" not in h:
                    out.append(f"{h}:{port}")
                elif ip:
                    out.append(f"{ip}:{port}")
    except Exception as e:
        log(f"  Quake搜索失败: {e}")
    out = list(dict.fromkeys(out))
    SEARCH_CACHE[cache_key] = out
    log(f"  Quake搜到 {len(out)} 个: {query}")
    return out

def build_query(cfg):
    q = cfg.get("fofa_query", "")
    parts = ['server:"udpxy"']
    region = cfg.get("prefer_region", "")
    m = re.search(r'country\s*=\s*"?([A-Z]{2})"?', q)
    if region and re.search(r"[\u4e00-\u9fff]", region) and not m:
        parts.append(f'province:"{region}"')
        parts.append('country:"China"')
    elif m:
        parts.append(f'country:"{COUNTRY.get(m.group(1), m.group(1))}"')
    if cfg.get("require_domain") or "is_domain" in q:
        parts.append('is_domain:"true"')
    if cfg.get("org"):
        parts.append(f'org:"{cfg["org"]}"')
    return " AND ".join(parts)

# ---------- txt 池 ----------
def pool_path(cfg):
    region = cfg.get("prefer_region", "")
    cat = PROV_CAT.get(region)
    if not cat:
        out = cfg.get("output_m3u", "")
        cat = Path(out).stem if out and Path(out).stem != "iptv" else "all"
    return POOL_DIR / f"ips_{cat}.txt"

def load_pool(path):
    if not path.exists():
        return []
    hosts = [l.strip() for l in path.read_text(encoding="utf-8", errors="ignore").splitlines()]
    hosts = [h for h in hosts if h and "*" not in h and ":" in h]
    return list(dict.fromkeys(hosts))

def save_pool(path, hosts):
    old = load_pool(path)
    merged = list(dict.fromkeys(old + hosts))
    # 域名优先, 管得久
    merged.sort(key=lambda h: (bool(re.match(r"\d+\.\d+\.\d+\.\d+", h)), h))
    path.write_text("\n".join(merged) + "\n", encoding="utf-8")
    return len(merged) - len(old)

# ---------- 测源 ----------
def test_host(host, udp):
    try:
        req = urllib.request.Request(f"http://{host}/udp/{udp}",
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3) as r:
            if r.status == 200:
                chunk = r.read(4096)
                if chunk and b"<html" not in chunk[:500].lower():
                    return host
    except Exception:
        pass
    return None

def find_playable(hosts, udp, label):
    hosts = [h for h in hosts if h not in USED]
    if not hosts:
        return None
    # 域名先测
    hosts.sort(key=lambda h: bool(re.match(r"\d+\.\d+\.\d+\.\d+", h)))
    log(f"  {label}: 测 {len(hosts)} 个")
    with ThreadPoolExecutor(max_workers=50) as ex:
        futs = {ex.submit(test_host, h, udp): h for h in hosts}
        for f in as_completed(futs):
            host = f.result()
            if host:
                ex.shutdown(wait=False, cancel_futures=True)
                return host
    return None

# ---------- m3u/txt 当前源与替换 ----------
def current_host_m3u(text, group):
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("#EXTINF") and f'group-title="{group}"' in line:
            if i + 1 < len(lines) and "/udp/" in lines[i + 1]:
                m = re.match(r"https?://([^/]+)/udp/", lines[i + 1].strip())
                if m:
                    return m.group(1)
    return None

def current_host_txt(text, group):
    in_group = False
    for line in text.splitlines():
        if "#genre#" in line:
            in_group = group in line
            continue
        if in_group and "/udp/" in line:
            m = re.search(r"https?://([^/]+)/udp/", line)
            if m:
                return m.group(1)
    return None

def replace_m3u(text, group, new_host):
    lines, out, i = text.splitlines(), [], 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("#EXTINF") and f'group-title="{group}"' in line:
            out.append(line)
            if i + 1 < len(lines) and "/udp/" in lines[i + 1]:
                stream = lines[i + 1].split("/udp/")[-1].strip()
                out.append(f"http://{new_host}/udp/{stream}")
                i += 2
                continue
        out.append(line)
        i += 1
    return "\n".join(out) + "\n"

def replace_txt(text, group, new_host):
    out, in_group = [], False
    for line in text.splitlines():
        if "#genre#" in line:
            in_group = group in line
            out.append(line)
            continue
        if in_group and "," in line and "/udp/" in line:
            name, url = line.split(",", 1)
            stream = url.split("/udp/")[-1].strip()
            out.append(f"{name},http://{new_host}/udp/{stream}")
        else:
            out.append(line)
    return "\n".join(out) + "\n"

FILE_CACHE = {}

def read_file(name):
    if name in FILE_CACHE:
        return FILE_CACHE[name]
    p = ROOT / name
    return p.read_text(encoding="utf-8", errors="ignore") if p.exists() else ""

def process_group(cfg):
    name = cfg["name"]
    udp = cfg.get("test_udp")
    m3u_name, txt_name = cfg.get("output_m3u"), cfg.get("output_txt")
    m3u_text = read_file(m3u_name) if m3u_name else ""
    txt_text = read_file(txt_name) if txt_name else ""
    if not udp:
        m = re.search(r"/udp/([0-9.]+:\d+)", m3u_text or txt_text)
        udp = m.group(1) if m else None
    if not udp:
        log(f"[{name}] 没测试流, 跳过")
        return
    log(f"\n[{name}] 测试流 udp/{udp}")

    # 1. 当前源能播不换
    cur = (current_host_m3u(m3u_text, name) if m3u_text else None) or \
          (current_host_txt(txt_text, name) if txt_text else None)
    if cur and test_host(cur, udp):
        USED.add(cur)
        log(f"[{name}] 当前源 {cur} 能播, 不换")
        return
    if cur:
        log(f"[{name}] 当前源 {cur} 坏了, 找新的")

    # 2. 先测 txt 池
    pool = pool_path(cfg)
    best = find_playable(load_pool(pool), udp, f"txt池 {pool.name}")

    # 3. txt 没有 -> Quake cookie 搜, 存回 txt 再测
    if not best:
        found = quake_search(build_query(cfg), size=20)
        if found:
            added = save_pool(pool, found)
            log(f"  存回 {pool.name}, 新增 {added} 个")
            best = find_playable(found, udp, "Quake新搜")
            time.sleep(2)

    if not best:
        log(f"[{name}] 没找到能播的, 保持原样")
        return

    USED.add(best)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if m3u_name and m3u_text:
        updated = re.sub(r"# 更新时间:.*", f"# 更新时间: {ts}", replace_m3u(m3u_text, name, best))
        FILE_CACHE[m3u_name] = updated
    if txt_name and txt_text:
        updated = re.sub(r"# 更新时间:.*", f"# 更新时间: {ts}", replace_txt(txt_text, name, best))
        FILE_CACHE[txt_name] = updated
    log(f"[{name}] 换成 {best}")

def collect_nodes():
    pool = POOL_DIR / "ips_node.txt"
    # 节点只用这一条搜索词, 不加国家等其它条件; 结果只要 IP,
    # 域名转 IP 入表 (内嵌 IP 抠取/DNS 解析), 不直接删, 删了丢节点
    old = []
    for h in load_pool(pool):
        c = entry_to_ip(h)
        if c and c not in old:
            old.append(c)
    pool.write_text("\n".join(old) + ("\n" if old else ""), encoding="utf-8")
    found = quake_search('title:"Directory listing for /" AND body:"sub"', size=20, ip_only=True)
    found = [c for c in (entry_to_ip(h) for h in found) if c]
    if found:
        added = save_pool(pool, found)
        log(f"[node] 搜到 {len(found)}, 新增 {added}")
    else:
        log("[node] 搜到 0")

def main():
    log(f"=== Quake匹配开始 {datetime.now():%Y-%m-%d %H:%M:%S} ===")
    cfg_file = ROOT / "config.json"
    groups = json.loads(cfg_file.read_text(encoding="utf-8")) if cfg_file.exists() else []
    log(f"共 {len(groups)} 个分组")
    for cfg in groups:
        try:
            process_group(cfg)
        except Exception as e:
            log(f"[{cfg.get('name','?')}] 异常: {e}")
    for name, content in FILE_CACHE.items():
        (ROOT / name).write_text(content, encoding="utf-8")
        log(f"已写入 {name}")
    collect_nodes()
    log("=== 完成 ===")

if __name__ == "__main__":
    main()
