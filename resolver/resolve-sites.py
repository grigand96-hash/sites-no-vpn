#!/usr/bin/env python3
"""Собирает WireGuard-конфиг, в котором указанные сайты идут мимо VPN.

Использование:

Список сайтов — sites.txt рядом со скриптом. В нём по строке:
    boosty.to            домен (будут найдены его адреса и подсети)
    95.181.179.0/24      подсеть вручную
    AS48158              все сети автономной системы (для видеохостингов с меняющимися серверами)
    # комментарий

Для доменов скрипт спрашивает несколько DNS (включая российский Яндекс,
чтобы получить адреса, которые видит РФ), а потом по каждому адресу находит
его BGP-подсеть и исключает её целиком. Так исключение не ломается, когда
сайт меняет адрес внутри своей сети.
"""
import argparse
import json
import time
import urllib.request
import ipaddress as ip
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESOLVERS = ["77.88.8.8", "1.1.1.1", "8.8.8.8"]  # Яндекс первым: адреса для РФ
SUBDOMAINS = ["", "www.", "api.", "static.", "cdn.", "images.", "img.", "media."]
MAX_PREFIX = 16  # подсеть шире /16 не берём целиком (это уже провайдер), берём /24


def dig(name, server):
    try:
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=1", "A", name, f"@{server}"],
                             capture_output=True, text=True, timeout=10).stdout
    except subprocess.TimeoutExpired:
        return set()
    return {l for l in out.split() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", l)}


def resolve(domain):
    ips = set()
    for sub in SUBDOMAINS:
        for srv in RESOLVERS:
            ips |= dig(sub + domain, srv)
    return ips


def bgp_prefixes(ips):
    """IP -> BGP-префикс через whois.cymru.com (одним запросом)."""
    if not ips:
        return {}
    query = "begin\nverbose\n" + "\n".join(sorted(ips)) + "\nend\n"
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=15) as s:
            s.sendall(query.encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
    except OSError as e:
        print(f"  ! whois недоступен ({e}), беру /24 для каждого адреса", file=sys.stderr)
        return {}
    res = {}
    for line in data.decode(errors="ignore").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[1]):
            res[parts[1]] = (parts[2], parts[6], int(parts[0]) if parts[0].isdigit() else 0)
    return res


AS_CACHE = Path.home() / "Library/Caches/sites-no-vpn-as.json"
# Крупные облака и CDN: их сети целиком мимо VPN не пускаем, только конкретные адреса.
BIG_AS = {13335, 15169, 16509, 14618, 8075, 20940, 16625, 54113, 32934, 24940, 16276, 14061,
          13238, 208722, 200350, 47764, 714, 6185, 2906, 396982, 19551, 209242, 8987, 22822,
          210756, 199524, 49505, 9123, 57724, 59796, 200449, 12389, 8359, 3216, 31133, 29182}
MAX_BIG_PREFIX = 22  # у крупных облаков подсеть шире /22 целиком не берём
MAX_AS_SIZE = 1 << 16  # AS не больше /16 в сумме считаем «своей сетью сайта»
COMMON = re.compile(r"(^|\.)(google|gstatic|googleapis|googlevideo|doubleclick|googletagmanager|"
                    r"google-analytics|googlesyndication|yandex|yastatic|ya\.ru|facebook|fbcdn|"
                    r"cloudflareinsights|cloudflare|jsdelivr|cdnjs|unpkg|apple|icloud|mozilla|"
                    r"sentry|hotjar|vk\.com|mail\.ru|tiktok)\.", re.I)
# Реклама и счётчики: сайту для работы не нужны, а сидят в больших чужих сетях.
ADS = re.compile(r"(^|[.-])(ads?|adservice|adserver|rtb|track(ing|er)?|pixel|counter|metri[ck]a?|analytics|"
                 r"telemetry|criteo|adfox|adriver|artfut|otm-r|mytarget|tns-counter|top-fwz1|admitad|"
                 r"taboola|outbrain|amplitude|mixpanel|segment)([.-])", re.I)


def whois_query(host, query):
    with socket.create_connection((host, 43), timeout=20) as s:
        s.sendall(query.encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return data.decode(errors="ignore")


def as_prefixes(asn):
    """Все IPv4-сети AS: объявленные (RIPEstat) + зарегистрированные (RADb). Кэш на случай сбоя."""
    cache = json.loads(AS_CACHE.read_text()) if AS_CACHE.exists() else {}
    key = str(asn)
    hit = cache.get(key)
    if hit and time.time() - hit["t"] < 86400:
        return hit["p"]
    nets = set()
    try:
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
        with urllib.request.urlopen(url, timeout=20) as r:
            nets |= {p["prefix"] for p in json.load(r)["data"]["prefixes"] if ":" not in p["prefix"]}
    except Exception as e:
        print(f"  ! RIPEstat недоступен для AS{asn}: {e}", file=sys.stderr)
    try:
        nets |= set(re.findall(r"^route:\s*(\S+)", whois_query("whois.radb.net", f"-i origin AS{asn}\r\n"), re.M))
    except OSError as e:
        print(f"  ! RADb недоступен для AS{asn}: {e}", file=sys.stderr)
    good = []
    for n in nets:
        try:
            net = ip.ip_network(n, strict=False)
            if net.version == 4 and net.prefixlen >= 8:
                good.append(net)
        except ValueError:
            pass
    res = [str(n) for n in ip.collapse_addresses(good)]
    if res:
        cache[key] = {"t": time.time(), "p": res}
        AS_CACHE.write_text(json.dumps(cache))
        return res
    return hit["p"] if hit else []


def as_info(ips):
    """IP -> (asn, prefix, имя AS) через whois.cymru.com."""
    if not ips:
        return {}
    try:
        data = whois_query("whois.cymru.com", "begin\nverbose\n" + "\n".join(sorted(ips)) + "\nend\n")
    except OSError:
        return {}
    res = {}
    for line in data.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[1]) and parts[0].isdigit():
            res[parts[1]] = (int(parts[0]), parts[2], parts[6])
    return res


def base_domain(h):
    parts = h.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-2]) <= 3 and len(parts[-1]) == 2:  # co.uk, com.ru
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def suggest(site, items, protected):
    """Что добавить к сайту по найденным при проверке хостам и адресам. Печатает JSON."""
    is_ip = lambda x: re.fullmatch(r"\d+\.\d+\.\d+\.\d+", x)
    hosts = sorted({i.lower() for i in items if not is_ip(i) and "." in i})
    raw_ips = {i for i in items if is_ip(i)}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(24) as ex:
        found = list(ex.map(lambda h: set().union(*(dig(h, srv) for srv in RESOLVERS)), hosts))
    host_ips = dict(zip(hosts, found))
    all_ips = set(raw_ips).union(*host_ips.values()) if host_ips else set(raw_ips)
    all_ips = {a for a in all_ips if ip.ip_address(a).is_global}
    info = as_info(all_ips)
    sizes = {}

    def as_ok(asn):
        if asn in BIG_AS:
            return False
        if asn not in sizes:
            pf = as_prefixes(asn)
            size = sum(ip.ip_network(p).num_addresses for p in pf)
            hit_prot = any(ip.ip_address(p) in ip.ip_network(n) for p in protected for n in pf)
            sizes[asn] = (size, hit_prot)
        size, hit_prot = sizes[asn]
        return 0 < size <= MAX_AS_SIZE and not hit_prot

    rows = {}
    def put(entry, label, checked, note):
        r = rows.setdefault(entry, {"entry": entry, "labels": [], "checked": False, "note": note})
        if label not in r["labels"]:
            r["labels"].append(label)
        r["checked"] = r["checked"] or checked

    sb = base_domain(site)
    known_ips = set().union(*host_ips.values()) if host_ips else set()
    for h in hosts:
        ips = {a for a in host_ips[h] if a in all_ips}
        if not ips or base_domain(h) == sb and h == site:
            continue
        own = base_domain(h) == sb
        ad = not own and bool(ADS.search(h + "."))
        common = ad or bool(COMMON.search(h + "."))
        asns = {info[a][0] for a in ips if a in info}
        small = [a for a in asns if as_ok(a)]
        if small and not common and not own:
            for a in small:
                name = next(v[2] for v in info.values() if v[0] == a)
                put(f"AS{a}", h, True, f"вся сеть {name}")
        else:
            put(h, h, own or not common, "реклама или счётчик" if ad else "общий сервис" if common else "")
    for a in sorted(raw_ips - known_ips):
        if a not in all_ips or a not in info:
            continue
        asn, pfx, name = info[a]
        if as_ok(asn):
            put(f"AS{asn}", a, True, f"вся сеть {name}")
        else:
            net = ip.ip_network(pfx, strict=False) if pfx and pfx != "NA" else None
            if net is None or net.prefixlen < MAX_PREFIX:
                net = ip.ip_network(f"{a}/24", strict=False)
            put(str(net), a, False, f"адрес без имени, {name}")
    print(json.dumps(sorted(rows.values(), key=lambda r: (not r["checked"], r["entry"])), ensure_ascii=False))


def load_sites(path):
    """Строки списка: (значение, найдено_проверкой). Найденные проверкой помечены «# ← сайт»."""
    items = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            items.append((line, "←" in raw))
    return items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="", help="WireGuard-конфиг: его Endpoint/DNS/Address не исключаются")
    ap.add_argument("--out", help="куда записать WireGuard-конфиг с исключениями (нужен --base)")
    ap.add_argument("--sites", default=str(HERE / "sites.txt"))
    ap.add_argument("--also", help="ещё один список сайтов, если файл есть (сайты, открытые разово)")
    ap.add_argument("--cache", help="файл кэша сетей AS")
    ap.add_argument("--cidrs-out", help="только записать список подсетей для обхода VPN (для службы vpn-bypass)")
    ap.add_argument("--suggest", nargs="+", metavar="HOST_OR_IP", help="подсказать, что добавить к сайту (JSON)")
    ap.add_argument("--site", help="сайт, для которого --suggest")
    args = ap.parse_args()

    global AS_CACHE
    if args.cache:
        AS_CACHE = Path(args.cache)
    basep = Path(args.base) if args.base else None
    base = basep.read_text() if basep and basep.exists() else ""
    protected = []
    for key in ("Endpoint", "DNS", "Address"):
        m = re.search(rf"^\s*{key}\s*=\s*(.+)$", base, re.M)
        if m:
            protected += re.findall(r"\d+\.\d+\.\d+\.\d+", m.group(1))
    if args.suggest:
        return suggest(args.site or "", args.suggest, protected)

    excludes = []
    domains = []
    also = load_sites(Path(args.also)) if args.also and Path(args.also).exists() else []
    for item, extra in load_sites(Path(args.sites)) + also:
        if m := re.fullmatch(r"(?i)AS(\d+)", item):
            pf = as_prefixes(int(m.group(1)))
            excludes += [ip.ip_network(p) for p in pf]
            print(f"{item}: вся сеть, подсетей {len(pf)}")
            continue
        try:
            excludes.append(ip.ip_network(item, strict=False))
            print(f"{item}: подсеть вручную")
        except ValueError:
            domains.append((item, extra))

    # Все DNS-запросы разом. Поддомены (www, api, cdn…) угадываем только для самих сайтов:
    # адреса, найденные проверкой, уже точные.
    from concurrent.futures import ThreadPoolExecutor
    jobs = [(d, sub + d, srv) for d, extra in domains for sub in ([""] if extra else SUBDOMAINS) for srv in RESOLVERS]
    found = {d: set() for d, _ in domains}
    with ThreadPoolExecutor(32) as ex:
        for (d, _, _), res in zip(jobs, ex.map(lambda j: dig(j[1], j[2]), jobs)):
            found[d] |= res
    info = bgp_prefixes(set().union(*found.values())) if found else {}
    # Прошлые подсети каждого домена: если DNS сейчас молчит (нет сети, сбой),
    # оставляем их, иначе служба сняла бы рабочие маршруты.
    lastp = Path(args.cidrs_out).with_name("resolved.json") if args.cidrs_out else None
    try:
        last = json.loads(lastp.read_text()) if lastp and lastp.exists() else {}
    except (OSError, ValueError):
        last = {}
    keep = {}
    for item, _ in domains:
        ips = found[item]
        if not ips:
            old = []
            for n in last.get(item, []):
                try:
                    old.append(ip.ip_network(n))
                except ValueError:
                    pass
            if old:
                excludes += old
                keep[item] = [str(n) for n in old]
                print(f"{item}: не удалось найти адреса, оставляю прежние ({len(old)})", file=sys.stderr)
            else:
                print(f"{item}: не удалось найти адреса, пропускаю", file=sys.stderr)
            continue
        nets = set()
        for a in ips:
            pfx, owner, asn = info.get(a, (None, "?", 0))
            net = ip.ip_network(pfx, strict=False) if pfx and pfx != "NA" else None
            # У крупных облаков и CDN в одной подсети живут тысячи чужих сайтов: берём только /24 вокруг адреса.
            limit = MAX_BIG_PREFIX if asn in BIG_AS else MAX_PREFIX
            if net is None or net.prefixlen < limit:
                net = ip.ip_network(f"{a}/24", strict=False)
            nets.add((net, owner))
        for net, owner in sorted(nets):
            excludes.append(net)
        keep[item] = sorted(str(n) for n, _ in nets)
        print(f"{item}: адреса {', '.join(sorted(ips))} -> "
              + ", ".join(f"{n} ({o})" for n, o in sorted(nets)))

    # Адреса сервера, DNS и самого туннеля не исключаем: иначе VPN или DNS сломаются.
    for p in map(ip.ip_address, protected):
        bad = [n for n in excludes if p in n]
        if bad:
            print(f"! Подсети {[str(b) for b in bad]} содержат служебный адрес {p}, убираю их", file=sys.stderr)
            excludes = [n for n in excludes if p not in n]

    if args.cidrs_out:
        nets = [str(n) for n in ip.collapse_addresses(excludes)]
        outp = Path(args.cidrs_out)
        tmp = outp.with_suffix(".tmp")
        tmp.write_text("".join(n + "\n" for n in nets))
        tmp.replace(outp)
        lastp.write_text(json.dumps(keep, ensure_ascii=False))
        print(f"\nГотово: подсетей мимо VPN: {len(nets)}")
        return

    if not (args.out and base):
        sys.exit("Укажите --cidrs-out или пару --base и --out")
    allowed = [ip.ip_network("0.0.0.0/0")]
    for ex in ip.collapse_addresses(excludes):
        nxt = []
        for net in allowed:
            if ex.subnet_of(net):
                nxt.extend(net.address_exclude(ex))
            elif not net.subnet_of(ex):
                nxt.append(net)
        allowed = nxt
    # Без ::/0: иначе macOS делает туннель основным и гонит в него ВЕСЬ IPv4, ломая исключения.
    allowed_str = ", ".join(str(n) for n in sorted(allowed))

    out, n = re.subn(r"^\s*AllowedIPs\s*=.*$", f"AllowedIPs = {allowed_str}", base, flags=re.M)
    if n != 1:
        sys.exit("В базовом конфиге не нашёл ровно одну строку AllowedIPs")
    outp = Path(args.out)
    outp.write_text(out)
    os.chmod(outp, 0o600)
    print(f"\nГотово: {outp}  (исключено подсетей: {len(list(ip.collapse_addresses(excludes)))})")
    print("Импорт: WireGuard -> Import Tunnel(s) from File.")


if __name__ == "__main__":
    main()
