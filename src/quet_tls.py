
import argparse
import csv
import json
import random
import re
import socket
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, FIRST_COMPLETED, wait
from pathlib import Path
from urllib.parse import urlsplit

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from thu_vien_quet_tls import scan_single_domain  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = BASE_DIR / "data" / "output"
DEFAULT_MASTER_CACHE = OUT_DIR / "host_tls_master.csv"

FIELDS = [
    "host",
    "status",
    "ca_brand",
    "issuer_o",
    "issuer_cn",
    "issuer_dn",
    "subject_cn",
    "tls_version",
    "cipher_suite",
    "key_type",
    "key_bits",
    "validity_days",
    "days_remaining",
    "is_short_lived",
    "is_self_signed",
    "is_expired",
    "has_sct",
    "latency_ms",
]
O_RE = re.compile(r"(?:^|,)O=((?:\\,|[^,])+)")


def issuer_org(issuer_dn: str) -> str:
    m = O_RE.search(issuer_dn or "")
    return m.group(1).replace("\\,", ",").strip('"\' ') if m else ""


def _normalize_row(row: dict) -> dict:
    """Đảm bảo mọi dòng đọc từ checkpoint/cache đều có đủ 18 cột chuẩn."""
    out = {k: row.get(k, "") for k in FIELDS}
    if not out["issuer_o"] and out["issuer_dn"] and out["issuer_dn"] != "N/A":
        out["issuer_o"] = issuer_org(out["issuer_dn"])
    return out


def _has_rich_metadata(row: dict) -> bool:
    """Kiểm tra dòng cache có đầy đủ siêu dữ liệu mới hay là cache 6 cột cũ."""
    if row.get("status") != "SUCCESS":
        return True
    return str(row.get("validity_days", "")).strip() not in ("", "None")


def read_urls(path: Path):
    urls = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            u = parts[0].strip()
            if not u:
                continue
            st = parts[1] if len(parts) > 1 else ""
            try:
                host = (urlsplit(u).hostname or "").lower().rstrip(".")
            except ValueError:
                continue
            if host:
                urls.append((host, u.startswith("https://"), st))
    return urls


def load_csv_rows(path: Path, require_rich: bool = False) -> dict:
    done = {}
    if path and path.exists():
        with open(path, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                h = (row.get("host") or "").strip().lower()
                if not h:
                    continue
                norm = _normalize_row(row)
                if require_rich and not _has_rich_metadata(norm):
                    continue
                done[h] = norm
    return done


def scan_hosts(hosts, ckpt: Path, master_cache: Path, threads: int, timeout: float):
    # Kiểm tra kết nối mạng trước khi ghi checkpoint
    socket.getaddrinfo("cloudflare.com", 443)

    done = load_csv_rows(ckpt, require_rich=False)
    master = load_csv_rows(master_cache, require_rich=True) if master_cache else {}

    # Bổ sung từ master cache vào checkpoint của lần chạy hiện tại
    reused_rows = []
    for h in hosts:
        if h not in done and h in master:
            done[h] = master[h]
            reused_rows.append(master[h])

    if reused_rows:
        new_ckpt = not ckpt.exists() or ckpt.stat().st_size == 0
        with open(ckpt, "a", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            if new_ckpt:
                w.writeheader()
            w.writerows(reused_rows)

    todo = [h for h in hosts if h not in done]
    random.Random(42).shuffle(todo)
    print(
        f"[scan] Tổng {len(hosts):,} host | đã có trong ckpt: {len(done) - len(reused_rows):,} | "
        f"tái dùng master cache: {len(reused_rows):,} | cần quét mới: {len(todo):,}",
        flush=True,
    )
    if not todo:
        return done

    # Nếu ckpt cũ đang dùng schema 6 cột, nâng cấp header lên 18 cột an toàn
    if ckpt.exists() and ckpt.stat().st_size > 0:
        with open(ckpt, encoding="utf-8", newline="") as fh:
            first_header = next(csv.reader(fh), [])
        if first_header != FIELDS:
            existing_rows = list(done.values())
            tmp_ckpt = ckpt.with_suffix(".upgrade.tmp")
            with open(tmp_ckpt, "w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=FIELDS)
                w.writeheader()
                w.writerows(existing_rows)
            tmp_ckpt.replace(ckpt)

    new_ckpt = not ckpt.exists() or ckpt.stat().st_size == 0
    new_master = master_cache and (not master_cache.exists() or master_cache.stat().st_size == 0)

    lock = threading.Lock()
    t0, n, ok = time.time(), 0, 0
    ckpt_fh = open(ckpt, "a", encoding="utf-8", newline="")
    master_fh = open(master_cache, "a", encoding="utf-8", newline="") if master_cache else None
    try:
        w_ckpt = csv.DictWriter(ckpt_fh, fieldnames=FIELDS)
        if new_ckpt:
            w_ckpt.writeheader()
        w_master = csv.DictWriter(master_fh, fieldnames=FIELDS) if master_fh else None
        if w_master and new_master:
            w_master.writeheader()

        # Dùng sliding window (2 * threads) thay vì tạo 100k Future cùng lúc để tiết kiệm RAM
        with ThreadPoolExecutor(max_workers=threads) as ex:
            host_iter = iter(todo)
            pending = {}

            def submit_one():
                try:
                    h_next = next(host_iter)
                except StopIteration:
                    return False
                pending[ex.submit(scan_single_domain, h_next, 0, timeout)] = h_next
                return True

            for _ in range(min(len(todo), threads * 2)):
                submit_one()

            while pending:
                finished_futs, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
                for f in finished_futs:
                    h = pending.pop(f)
                    submit_one()
                    try:
                        r = f.result()
                    except Exception as e:
                        r = {"status": f"ERROR: {str(e)[:40]}"}

                    iss_dn = r.get("issuer_dn", "N/A")
                    iss_o = issuer_org(iss_dn)
                    brand = r.get("ca_brand", "N/A")
                    if brand.endswith("\\") and iss_o:
                        brand = iss_o

                    row = {
                        "host": h,
                        "status": r.get("status", "FAILED"),
                        "ca_brand": brand,
                        "issuer_o": iss_o,
                        "issuer_cn": r.get("issuer_cn", ""),
                        "issuer_dn": iss_dn,
                        "subject_cn": r.get("subject_cn", ""),
                        "tls_version": r.get("tls_version", "N/A"),
                        "cipher_suite": r.get("cipher_suite", "N/A"),
                        "key_type": r.get("key_type", "N/A"),
                        "key_bits": r.get("key_bits", 0),
                        "validity_days": r.get("validity_days", 0),
                        "days_remaining": r.get("days_remaining", 0),
                        "is_short_lived": r.get("is_short_lived", False),
                        "is_self_signed": r.get("is_self_signed", False),
                        "is_expired": r.get("is_expired", False),
                        "has_sct": r.get("has_sct", False),
                        "latency_ms": r.get("latency_ms", 0),
                    }
                    with lock:
                        w_ckpt.writerow(row)
                        if w_master:
                            w_master.writerow(row)
                        done[h] = row
                        n += 1
                        ok += row["status"] == "SUCCESS"
                        if n % 1000 == 0 or n == len(todo):
                            ckpt_fh.flush()
                            if master_fh:
                                master_fh.flush()
                            el = max(time.time() - t0, 0.001)
                            rate = n / el
                            eta_m = (len(todo) - n) / rate / 60 if rate > 0 else 0
                            print(
                                f"  [{n:,}/{len(todo):,}] ok={ok:,} ({100 * ok / n:.1f}%) "
                                f"rate={rate:.0f}/s ETA={eta_m:.1f}m",
                                flush=True,
                            )
    finally:
        ckpt_fh.close()
        if master_fh:
            master_fh.close()
    return done


def summarize(label, rows, total, out_rows):
    """rows: list[(brand, issuer_o)] cho các đơn vị (URL hoặc host) có chứng chỉ."""
    n = len(rows)
    brands = Counter(b for b, _ in rows)
    orgs = {o for _, o in rows if o}
    le = brands.get("Let's Encrypt", 0)
    print(f"\n--- {label} ---")
    if total == 0:
        print("  (không có đơn vị nào để đếm - bỏ qua)")
        out_rows.append({
            "variant": label,
            "units": 0,
            "with_cert": 0,
            "with_cert_pct": 0,
            "issuer_orgs": 0,
            "lets_encrypt_pct": 0,
        })
        return
    print(f"  Có chứng chỉ: {n:,}/{total:,} ({100 * n / total:.1f}%) | số tổ chức phát hành: {len(orgs):,}")
    if n:
        print(f"  Let's Encrypt: {le:,} ({100 * le / n:.1f}%)")
        for b, c in brands.most_common(8):
            print(f"    {b:<28}{c:>9,}  {100 * c / n:5.1f}%")
    out_rows.append({
        "variant": label,
        "units": total,
        "with_cert": n,
        "with_cert_pct": round(100 * n / total, 2) if total else 0,
        "issuer_orgs": len(orgs),
        "lets_encrypt_pct": round(100 * le / n, 2) if n else 0,
    })


def _as_bool(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes")


def _as_int(v, default=0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default


def compute_extended_metrics(hosts, res: dict) -> dict:
    """Tổng hợp các chỉ số bảo mật & quản trị WebPKI mở rộng (TLS 1.3, ACME 90d, 398d, CT SCT, tự ký, hết hạn)."""
    statuses = Counter(res[h]["status"] for h in hosts if h in res)
    ok_rows = [res[h] for h in hosts if h in res and res[h]["status"] == "SUCCESS"]
    n_ok = len(ok_rows)
    if n_ok == 0:
        return {"total_hosts": len(hosts), "success_hosts": 0, "status_breakdown": dict(statuses)}

    tls_ver = Counter(r.get("tls_version", "N/A") for r in ok_rows)
    rich_rows = [r for r in ok_rows if _has_rich_metadata(r)]
    n_rich = len(rich_rows)

    def pct(cnt, denom):
        return round(100.0 * cnt / denom, 2) if denom else 0.0

    acme_90 = sum(1 for r in rich_rows if 0 < _as_int(r.get("validity_days")) <= 100)
    within_398 = sum(1 for r in rich_rows if 0 < _as_int(r.get("validity_days")) <= 398)
    over_398 = sum(1 for r in rich_rows if _as_int(r.get("validity_days")) > 398)
    self_signed = sum(1 for r in rich_rows if _as_bool(r.get("is_self_signed")))
    expired = sum(1 for r in rich_rows if _as_bool(r.get("is_expired")))
    has_sct = sum(1 for r in rich_rows if _as_bool(r.get("has_sct")))
    ecc_cnt = sum(1 for r in rich_rows if "ECC" in str(r.get("key_type", "")) or "EdDSA" in str(r.get("key_type", "")))
    rsa_cnt = sum(1 for r in rich_rows if str(r.get("key_type", "")) == "RSA")

    return {
        "total_hosts": len(hosts),
        "success_hosts": n_ok,
        "success_pct": pct(n_ok, len(hosts)),
        "rich_metadata_hosts": n_rich,
        "status_breakdown": dict(statuses.most_common(12)),
        "tls_version_pct": {k: pct(v, n_ok) for k, v in tls_ver.most_common()},
        "acme_short_lived_le_100d_pct": pct(acme_90, n_rich),
        "compliant_le_398d_pct": pct(within_398, n_rich),
        "over_398d_pct": pct(over_398, n_rich),
        "ecc_or_eddsa_pct": pct(ecc_cnt, n_rich),
        "rsa_pct": pct(rsa_cnt, n_rich),
        "ct_embedded_sct_pct": pct(has_sct, n_rich),
        "self_signed_pct": pct(self_signed, n_rich),
        "expired_pct": pct(expired, n_rich),
    }


def main():
    ap = argparse.ArgumentParser(description="Quét TLS đa luồng theo host duy nhất từ danh sách URL Common Crawl")
    ap.add_argument("--input", default=str(BASE_DIR / "data" / "input" / "common_crawl_1m_v2.tsv"))
    ap.add_argument("--threads", type=int, default=220)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max-hosts", type=int, default=0, help="chỉ quét N host đầu (thử nghiệm); 0 = tất cả")
    ap.add_argument("--tag", default="fig2_cc1m")
    ap.add_argument(
        "--master-cache",
        default=str(DEFAULT_MASTER_CACHE),
        help="File cache host dùng chung giữa các đợt quét (để rỗng nếu tắt)",
    )
    a = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    urls = read_urls(Path(a.input))
    host_counts = Counter(h for h, _, _ in urls)
    hosts = sorted(host_counts)
    if a.max_hosts:
        hosts = hosts[: a.max_hosts]
        keep = set(hosts)
        urls = [u for u in urls if u[0] in keep]
    n_https = sum(1 for _h, is_https, _st in urls if is_https)
    print(
        f"[input] {len(urls):,} URL, {len(hosts):,} host duy nhất "
        f"({100 * n_https / max(1, len(urls)):.1f}% https)",
        flush=True,
    )

    master_path = Path(a.master_cache) if a.master_cache else None
    res = scan_hosts(hosts, OUT_DIR / f"{a.tag}_quet_host.csv", master_path, a.threads, a.timeout)

    ok = lambda h: res[h]["status"] == "SUCCESS"
    pair = lambda h: (res[h]["ca_brand"], res[h]["issuer_o"])
    out_rows = []
    summarize("A: tat ca URL (cap host ap cho moi URL)", [pair(h) for h, s, st in urls if ok(h)], len(urls), out_rows)
    summarize("B: chi URL https:// (http:// = khong co cert)", [pair(h) for h, s, st in urls if s and ok(h)], len(urls), out_rows)
    summarize(
        "C: chi URL status 200",
        [pair(h) for h, s, st in urls if st == "200" and ok(h)],
        sum(1 for _, _, st in urls if st == "200"),
        out_rows,
    )
    summarize("D: moi host 1 lan (khong trong so)", [pair(h) for h in hosts if ok(h)], len(hosts), out_rows)

    summ = OUT_DIR / f"{a.tag}_tong_hop.csv"
    with open(summ, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0]))
        w.writeheader()
        w.writerows(out_rows)

    ext = compute_extended_metrics(hosts, res)
    ext_path = OUT_DIR / f"{a.tag}_chi_so_mo_rong.json"
    ext_path.write_text(json.dumps(ext, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\n[OK] Tổng hợp A/B/C/D : {summ}")
    print(f"[OK] Chỉ số mở rộng   : {ext_path}")
    print(
        f"     TLS 1.3: {ext.get('tls_version_pct', {}).get('TLSv1.3', 0)}% | "
        f"ACME <=100d: {ext.get('acme_short_lived_le_100d_pct', 0)}% | "
        f"<=398d: {ext.get('compliant_le_398d_pct', 0)}% | "
        f"CT SCT: {ext.get('ct_embedded_sct_pct', 0)}% | "
        f"Tự ký: {ext.get('self_signed_pct', 0)}% | "
        f"Hết hạn: {ext.get('expired_pct', 0)}%",
        flush=True,
    )


if __name__ == "__main__":
    main()
