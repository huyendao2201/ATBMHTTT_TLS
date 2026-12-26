r"""
Tái hiện sát nhất phương pháp Hình 2 của Grindal, Mueller & Srivastava (2025):
  "We then employed a script to pull certificate information from our list of URLs.
   Slightly more than half the sample did not return certificate information either because
   it was not present or the page did not load in the 10-second timespan we allocated
   before pulling data from the next URL."

Cơ chế kỹ thuật (chuẩn bài báo, hiệu năng cao bằng asyncio + ssl trên Windows):
- Gửi HTTP/HTTPS GET trực tiếp cho TỪNG URL trong danh sách 1.000.000 URL.
- Tổng ngân sách thời gian (deadline) cứng đúng 10,0 giây cho mỗi URL (bao gồm DNS + TCP + TLS + redirect + tải trang).
- Tự động đi theo chuyển hướng HTTP (301/302/303/307/308, tối đa 5 bước), kể cả http:// -> https:// hay đổi sang tên miền đích.
- Trích trực tiếp chứng chỉ X.509 từ socket TLS của kết nối HTTPS cuối cùng (dùng CERT_NONE để ghi nhận cả chứng chỉ nội bộ/tự ký như bài báo, đồng thời gắn cờ is_self_signed, is_expired, has_sct).
- Bộ nhớ đệm DNS bất đồng bộ + cache phân tích DER X.509 theo SHA-256 + giới hạn đồng thời theo từng host (tránh tự gây nghẽn/WAF).
- Lưu checkpoint từng lô 2.000 URL -> có thể dừng và chạy tiếp không mất dữ liệu.

Ví dụ kiểm chuẩn 10.000 URL:
  .\.venv\Scripts\python.exe src\tai_trang_lay_cert.py ^
      --input data\input\common_crawl_1m_v2.tsv --tag calib10k --limit 10000
"""
import argparse
import asyncio
import csv
import hashlib
import json
import random
import re
import socket
import ssl
import sys
import time
import warnings
from collections import Counter, defaultdict

warnings.filterwarnings("ignore")
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from cryptography import x509

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT_DIR / "data" / "output"

# Quy tắc chuẩn hóa CA Brand gọn nhẹ (không cần nạp pandas/matplotlib khi quét)
KNOWN_BRANDS = [
    ("Let's Encrypt", ["Internet Security Research Group", "ISRG", "Let's Encrypt"]),
    ("Google Trust Services", ["Google Trust Services", "Google Inc", "GTS"]),
    ("DigiCert", ["DigiCert", "Cybertrust", "Baltimore", "Symantec", "GeoTrust", "Thawte", "VeriSign", "Equifax", "Encryption Every"]),
    ("Sectigo", ["Sectigo", "Comodo", "USERTrust", "AddTrust"]),
    ("Cloudflare", ["Cloudflare", "Cloudflare Inc"]),
    ("Amazon", ["Amazon", "Amazon Trust Services"]),
    ("GoDaddy", ["GoDaddy", "Go Daddy", "Starfield"]),
    ("GlobalSign", ["GlobalSign"]),
    ("Certum", ["Asseco Data Systems", "Unizeto", "Certum"]),
    ("cPanel", ["cPanel"]),
    ("ZeroSSL", ["ZeroSSL"]),
    ("Microsoft", ["Microsoft Corporation", "Microsoft"]),
    ("Apple", ["Apple Inc", "Apple Computer"]),
    ("Entrust", ["Entrust", "AffirmTrust"]),
    ("IdenTrust", ["IdenTrust", "DST"]),
    ("SwissSign", ["SwissSign"]),
    ("Actalis", ["Actalis"]),
    ("HARICA", ["Hellenic Academic", "HARICA"]),
    ("Buypass", ["Buypass"]),
    ("T-Systems", ["T-Systems", "Telekom"]),
    ("QuoVadis", ["QuoVadis"]),
    ("SECOM", ["SECOM"]),
    ("Trustwave", ["Trustwave", "SecureTrust"]),
    ("Telia", ["Telia", "Sonera"]),
    ("NetLock", ["NetLock"]),
    ("D-TRUST", ["D-Trust", "D-TRUST"]),
    ("Chunghwa Telecom", ["Chunghwa Telecom"]),
    ("TrustAsia", ["TrustAsia"]),
    ("SSL.com", ["SSL Corporation", "SSL.com"]),
    ("GoGetSSL", ["GoGetSSL"]),
    ("VGCA (Vietnam Gov)", ["VGCA", "Ban Co yeu", "Government Certification Authority", "CA Chinh phu"]),
    ("VNPT-CA", ["VNPT-CA", "VNPT Certification Authority", "VNPT"]),
    ("Viettel-CA", ["Viettel-CA", "Viettel"]),
    ("BKAV-CA", ["BkavCA", "BKAV"]),
    ("FPT-CA", ["FPT-CA", "FPT Certification"]),
]
_O_RE = re.compile(r"(?:^|,)O=((?:\\,|[^,])+)")
_CN_RE = re.compile(r"(?:^|,)CN=((?:\\,|[^,])+)")


def extract_dn_attr(dn_str: str, attr: str = "O") -> str:
    pat = _O_RE if attr == "O" else _CN_RE
    m = pat.search(dn_str or "")
    return m.group(1).replace("\\,", ",").strip('"\' ') if m else ""


def normalize_brand(issuer_str: str) -> str:
    for brand, patterns in KNOWN_BRANDS:
        for p in patterns:
            if re.search(r"\b" + re.escape(p) + r"\b", issuer_str, re.IGNORECASE):
                return brand
    o_val = extract_dn_attr(issuer_str, "O")
    if len(o_val) > 2:
        return o_val
    cn_val = extract_dn_attr(issuer_str, "CN")
    return cn_val if cn_val else "Other / Unknown CA"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)

FIELDS = [
    "idx",
    "url",
    "orig_https",
    "cc_status",
    "ok",
    "http_status",
    "final_https",
    "final_host",
    "redirects",
    "bytes_read",
    "elapsed_ms",
    "error",
    "has_cert",
    "ca_brand",
    "issuer_o",
    "issuer_cn",
    "tls_version",
    "validity_days",
    "is_short_lived",
    "is_self_signed",
    "is_expired",
    "has_sct",
]

REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_HEADER_BYTES = 65536
MAX_BODY_BYTES = 262144  # Đọc tối đa 256 KB thân trang (đủ xác nhận tải trang thực, tránh kéo nhầm file media lớn)


def make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Cho phép kết nối cả máy chủ cũ có DH/TLS cũ để không mất chứng chỉ hợp lệ
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        pass
    return ctx


_CERT_CACHE = {}  # sha256_bytes -> dict


def parse_der_cached(der: bytes) -> dict:
    h = hashlib.sha256(der).digest()
    cached = _CERT_CACHE.get(h)
    if cached is not None:
        return cached

    info = {
        "ca_brand": "Other / Unknown CA",
        "issuer_o": "",
        "issuer_cn": "",
        "validity_days": 0,
        "is_short_lived": False,
        "is_self_signed": False,
        "is_expired": False,
        "has_sct": False,
    }
    try:
        cert = x509.load_der_x509_certificate(der)
        issuer_dn = cert.issuer.rfc4514_string()
        info["issuer_o"] = extract_dn_attr(issuer_dn, "O")
        info["issuer_cn"] = extract_dn_attr(issuer_dn, "CN")
        info["ca_brand"] = normalize_brand(issuer_dn)
        info["is_self_signed"] = (cert.issuer == cert.subject)
        try:
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
            vdays = (na - nb).days
            rem = (na - datetime.now(timezone.utc)).days
            info["validity_days"] = vdays
            info["is_short_lived"] = (0 < vdays <= 100)
            info["is_expired"] = (rem < 0)
        except Exception:
            pass
        try:
            cert.extensions.get_extension_for_oid(
                x509.oid.ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS
            )
            info["has_sct"] = True
        except Exception:
            info["has_sct"] = False
    except Exception:
        pass

    # Giữ cache gọn dưới 250k chứng chỉ (~40 MB RAM)
    if len(_CERT_CACHE) < 250000:
        _CERT_CACHE[h] = info
    return info


class AsyncRateLimiter:
    """Giới hạn tốc độ đều (token-paced) tránh bắn burst làm nghẽn DNS/NAT router."""

    def __init__(self, rps: float):
        self._interval = 1.0 / rps if rps > 0 else 0.0
        self._next_t = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> float:
        """Chờ đến slot tiếp theo và trả về thời gian đã chờ nội bộ (giây)."""
        if self._interval <= 0:
            return 0.0
        async with self._lock:
            now = time.monotonic()
            if now >= self._next_t:
                self._next_t = now + self._interval
                return 0.0
            wait_s = self._next_t - now
            self._next_t += self._interval
        if wait_s > 0:
            await asyncio.sleep(wait_s)
            return wait_s
        return 0.0


class AsyncDNSCache:
    """Bộ nhớ đệm DNS bất đồng bộ có giới hạn tốc độ truy vấn, chống tràn bộ định tuyến."""

    def __init__(self, max_workers: int = 24, dns_rps: float = 40.0):
        self._pool = ThreadPoolExecutor(max_workers=max_workers)
        self._limiter = AsyncRateLimiter(dns_rps)
        self._cache = {}       # host -> (family, ip) or None (chỉ cache None khi đã xác nhận)
        self._inflight = {}    # host -> asyncio.Future

    def _resolve_sync(self, host: str):
        # Ưu tiên IPv4 để tránh lỗi WinError 1232 khi mạng không có định tuyến IPv6
        for attempt in range(2):
            try:
                infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
                if infos:
                    return (socket.AF_INET, infos[0][4][0])
            except socket.gaierror as e:
                # 11001 = host not found (NXDOMAIN) -> không cần lặp; lỗi tạm thời thì thử lại sau 0.15s
                if getattr(e, "errno", 0) == 11001 and attempt == 0:
                    return None
                if attempt == 0:
                    time.sleep(0.15)
            except Exception:
                break
        return None

    async def resolve(self, host: str, timeout: float):
        """Trả về ((family, ip) | None | 'TIMEOUT', internal_wait_s)."""
        if host in self._cache:
            return self._cache[host], 0.0
        waited = 0.0
        fut = self._inflight.get(host)
        if fut is None:
            waited = await self._limiter.acquire()
            # Kiểm tra lại sau khi chờ slot
            if host in self._cache:
                return self._cache[host], waited
            fut = self._inflight.get(host)
            if fut is None:
                loop = asyncio.get_running_loop()
                fut = loop.run_in_executor(self._pool, self._resolve_sync, host)
                self._inflight[host] = fut

                def _on_done(f, h=host):
                    self._inflight.pop(h, None)
                    if not f.cancelled() and f.exception() is None:
                        self._cache[h] = f.result()

                fut.add_done_callback(_on_done)
        try:
            res = await asyncio.wait_for(asyncio.shield(fut), timeout=max(0.1, timeout))
            return res, waited
        except asyncio.TimeoutError:
            return "TIMEOUT", waited

    def close(self):
        self._pool.shutdown(wait=False)


def _encode_path_query(parsed) -> str:
    path = parsed.path or "/"
    try:
        path.encode("ascii")
    except UnicodeEncodeError:
        path = quote(path, safe="/:@!$&'()*+,;=-._~%")
    # Tránh ký tự điều khiển CRLF gây lỗi HTTP request line
    path = path.replace("\r", "").replace("\n", "").replace(" ", "%20")
    if parsed.query:
        q = parsed.query
        try:
            q.encode("ascii")
        except UnicodeEncodeError:
            q = quote(q, safe="/?:@!$&'()*+,;=-._~%=")
        q = q.replace("\r", "").replace("\n", "").replace(" ", "%20")
        return f"{path}?{q}"
    return path


def _safe_idna(host: str) -> str:
    try:
        host.encode("ascii")
        return host
    except UnicodeEncodeError:
        try:
            return host.encode("idna").decode("ascii")
        except Exception:
            return host


async def _close_writer(writer):
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.15)
    except Exception:
        pass


async def fetch_url_pageload(
    url: str,
    ssl_ctx: ssl.SSLContext,
    dns_cache: AsyncDNSCache,
    tcp_limiter: AsyncRateLimiter,
    host_sems: dict,
    max_per_host: int,
    total_timeout: float = 10.0,
    max_redirects: int = 5,
    read_body: bool = True,
) -> dict:
    """Tải trang sống 1 URL trong đúng giới hạn `total_timeout` giây, theo redirect & trích cert HTTPS cuối."""
    t0 = time.monotonic()
    deadline = t0 + total_timeout

    cur_url = url
    redirects = 0
    last_cert_info = None
    last_tls_ver = ""
    last_https = False
    last_host = ""
    http_status = 0
    bytes_read = 0
    err = ""

    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            err = "TIMEOUT"
            break

        try:
            parsed = urlsplit(cur_url)
        except ValueError:
            err = "BAD_URL"
            break

        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            err = f"BAD_SCHEME:{scheme[:12]}"
            break

        raw_host = (parsed.hostname or "").lower().rstrip(".")
        if not raw_host:
            err = "NO_HOST"
            break
        ascii_host = _safe_idna(raw_host)
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            err = "BAD_PORT"
            break

        is_https = (scheme == "https")
        last_https = is_https
        last_host = raw_host
        last_cert_info = None
        last_tls_ver = ""

        # 1. Phân giải DNS (có cache; không tính thời gian chờ hàng đợi pacing vào ngân sách 10s)
        ip_info, dns_wait = await dns_cache.resolve(ascii_host, timeout=min(rem, 4.0))
        deadline += dns_wait
        t0 += dns_wait
        if ip_info == "TIMEOUT":
            err = "DNS_TIMEOUT"
            break
        if ip_info is None:
            err = "DNS_ERROR"
            break
        family, ip_addr = ip_info

        # 2. Mở kết nối TCP (+ TLS nếu HTTPS) có giới hạn concurrency/host
        hsem = host_sems.get(ascii_host)
        if hsem is None:
            hsem = asyncio.Semaphore(max_per_host)
            host_sems[ascii_host] = hsem

        writer = None
        location = ""
        try:
            t_sem0 = time.monotonic()
            await hsem.acquire()
            sem_wait = time.monotonic() - t_sem0
            deadline += sem_wait
            t0 += sem_wait
        except Exception:
            err = "TIMEOUT"
            break

        try:
            tcp_wait = await tcp_limiter.acquire()
            deadline += tcp_wait
            t0 += tcp_wait
            rem = deadline - time.monotonic()
            if rem <= 0.05:
                err = "TIMEOUT"
                break

            connect_coro = asyncio.open_connection(
                host=ip_addr,
                port=port,
                family=family,
                ssl=ssl_ctx if is_https else None,
                server_hostname=ascii_host if is_https else None,
            )
            reader, writer = await asyncio.wait_for(connect_coro, timeout=rem)

            # Trích chứng chỉ X.509 ngay sau bắt tay TLS thành công
            if is_https:
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is not None:
                    der = ssl_obj.getpeercert(binary_form=True)
                    if der:
                        last_cert_info = parse_der_cached(der)
                    last_tls_ver = ssl_obj.version() or ""

            # 3. Gửi HTTP/1.1 GET request
            target_path = _encode_path_query(parsed)
            default_port = 443 if is_https else 80
            host_hdr = ascii_host if port == default_port else f"{ascii_host}:{port}"
            req = (
                f"GET {target_path} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                f"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
                f"Accept-Language: en-US,en;q=0.9\r\n"
                f"Accept-Encoding: gzip, deflate\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii", errors="ignore")
            writer.write(req)
            rem = deadline - time.monotonic()
            if rem <= 0.05:
                err = "TIMEOUT"
                break
            await asyncio.wait_for(writer.drain(), timeout=rem)

            # 4. Đọc status line + HTTP headers trong giới hạn thời gian còn lại
            rem = deadline - time.monotonic()
            if rem <= 0.05:
                err = "TIMEOUT"
                break
            status_line = await asyncio.wait_for(reader.readline(), timeout=rem)
            if not status_line:
                err = "EMPTY_RESPONSE"
                break
            parts = status_line.decode("latin-1", "replace").strip().split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                err = "BAD_HTTP_STATUS"
                break
            http_status = int(parts[1])

            hdr_bytes = len(status_line)
            content_len = None
            is_chunked = False
            while hdr_bytes < MAX_HEADER_BYTES:
                rem = deadline - time.monotonic()
                if rem <= 0.02:
                    err = "TIMEOUT"
                    break
                line = await asyncio.wait_for(reader.readline(), timeout=rem)
                if not line or line in (b"\r\n", b"\n"):
                    break
                hdr_bytes += len(line)
                dec = line.decode("latin-1", "replace")
                if ":" in dec:
                    k, v = dec.split(":", 1)
                    kl = k.strip().lower()
                    if kl == "location" and not location:
                        location = v.strip()
                    elif kl == "content-length" and content_len is None:
                        try:
                            content_len = int(v.strip())
                        except ValueError:
                            pass
                    elif kl == "transfer-encoding" and "chunked" in v.lower():
                        is_chunked = True
            if err:
                break

            # 5. Xử lý redirect nếu có
            if http_status in REDIRECT_CODES and location and redirects < max_redirects:
                next_url = urljoin(cur_url, location)
                redirects += 1
                cur_url = next_url
                continue

            # 6. Tải phần thân trang (xử lý đúng cả Content-Length, Chunked và EOF trong giới hạn 10s)
            if read_body and http_status not in (204, 304) and content_len != 0:
                got = 0
                if is_chunked:
                    while got < MAX_BODY_BYTES:
                        rem = deadline - time.monotonic()
                        if rem <= 0.02:
                            err = "BODY_TIMEOUT"
                            break
                        sz_line = await asyncio.wait_for(reader.readline(), timeout=rem)
                        if not sz_line:
                            break
                        sz_str = sz_line.split(b";", 1)[0].strip()
                        try:
                            chunk_sz = int(sz_str, 16)
                        except ValueError:
                            break
                        if chunk_sz == 0:
                            break
                        to_read = min(chunk_sz, MAX_BODY_BYTES - got)
                        rem_chunk = to_read
                        while rem_chunk > 0:
                            rem = deadline - time.monotonic()
                            if rem <= 0.02:
                                err = "BODY_TIMEOUT"
                                break
                            part = await asyncio.wait_for(reader.read(min(32768, rem_chunk)), timeout=rem)
                            if not part:
                                break
                            got += len(part)
                            rem_chunk -= len(part)
                        if err or got >= MAX_BODY_BYTES:
                            break
                        # Đọc nốt phần đuôi CRLF của chunk
                        rem = deadline - time.monotonic()
                        if rem > 0.02:
                            await asyncio.wait_for(reader.readline(), timeout=rem)
                else:
                    target_read = MAX_BODY_BYTES if content_len is None else min(content_len, MAX_BODY_BYTES)
                    while got < target_read:
                        rem = deadline - time.monotonic()
                        if rem <= 0.02:
                            err = "BODY_TIMEOUT"
                            break
                        chunk = await asyncio.wait_for(reader.read(min(32768, target_read - got)), timeout=rem)
                        if not chunk:
                            break
                        got += len(chunk)
                bytes_read = got

            # Hoàn thành tải trang (dù mã 200 hay 403/404...)
            break

        except asyncio.TimeoutError:
            err = "TIMEOUT"
            break
        except ConnectionRefusedError:
            err = "CONN_REFUSED"
            break
        except ssl.SSLError as e:
            err = f"SSL_ERROR:{type(e).__name__}"
            break
        except OSError as e:
            err = f"OS_ERROR:{getattr(e, 'winerror', None) or getattr(e, 'errno', '')}"
            break
        except Exception as e:
            err = f"ERR:{type(e).__name__}"
            break
        finally:
            await _close_writer(writer)
            hsem.release()

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
    page_loaded = (err == "" and http_status > 0)
    has_cert = bool(last_https and last_cert_info is not None)

    out = {
        "ok": page_loaded,
        "http_status": http_status,
        "final_https": last_https,
        "final_host": last_host,
        "redirects": redirects,
        "bytes_read": bytes_read,
        "elapsed_ms": elapsed_ms,
        "error": err,
        "has_cert": has_cert,
        "ca_brand": last_cert_info["ca_brand"] if has_cert else "",
        "issuer_o": last_cert_info["issuer_o"] if has_cert else "",
        "issuer_cn": last_cert_info["issuer_cn"] if has_cert else "",
        "tls_version": last_tls_ver if has_cert else "",
        "validity_days": last_cert_info["validity_days"] if has_cert else 0,
        "is_short_lived": last_cert_info["is_short_lived"] if has_cert else False,
        "is_self_signed": last_cert_info["is_self_signed"] if has_cert else False,
        "is_expired": last_cert_info["is_expired"] if has_cert else False,
        "has_sct": last_cert_info["has_sct"] if has_cert else False,
    }
    return out


def read_urls_indexed(path: Path, limit: int = 0, sample_seed: int = 42):
    """Đọc file TSV (url TAB cc_status) trả về list[(idx, url, cc_status)]. Nếu limit>0 thì lấy mẫu ngẫu nhiên đều."""
    items = []
    with open(path, encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            parts = line.rstrip("\n").split("\t")
            u = parts[0].strip()
            if not u:
                continue
            st = parts[1] if len(parts) > 1 else ""
            items.append((idx, u, st))
    if limit and limit < len(items):
        rnd = random.Random(sample_seed)
        items = rnd.sample(items, limit)
    return items


def load_done_indices(ckpt: Path) -> set:
    done = set()
    if ckpt.exists():
        with open(ckpt, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                try:
                    done.add(int(row["idx"]))
                except Exception:
                    continue
    return done


async def run_scan(args):
    # Tắt traceback vô hại của Windows ProactorEventLoop khi server từ xa reset socket lúc đóng
    loop = asyncio.get_running_loop()
    orig_handler = loop.get_exception_handler()

    def _quiet_win_transport_exc(lp, context):
        exc = context.get("exception")
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError)):
            return
        if orig_handler is not None:
            orig_handler(lp, context)
        else:
            lp.default_exception_handler(context)

    loop.set_exception_handler(_quiet_win_transport_exc)

    print("[pageload] Kiểm tra kết nối mạng và nạp danh sách URL...", flush=True)
    # Kiểm tra kết nối mạng nhanh trước khi chạy
    socket.getaddrinfo("cloudflare.com", 443)

    in_path = Path(args.input)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ckpt = OUT_DIR / f"pageload_{args.tag}.csv"

    items = read_urls_indexed(in_path, limit=args.limit, sample_seed=args.seed)
    done_idx = load_done_indices(ckpt)
    todo = [it for it in items if it[0] not in done_idx]

    # Xáo trộn thứ tự quét để các request liên tiếp rải đều trên nhiều host khác nhau
    random.Random(args.seed + 7).shuffle(todo)
    print(
        f"[pageload] Input: {in_path.name} | Tổng mục tiêu: {len(items):,} URL | "
        f"Đã có: {len(done_idx):,} | Cần quét: {len(todo):,} | "
        f"Concurrency: {args.concurrency} | Timeout: {args.timeout}s",
        flush=True,
    )

    if todo:
        ssl_ctx = make_ssl_context()
        dns_cache = AsyncDNSCache(max_workers=args.dns_workers, dns_rps=args.dns_rps)
        tcp_limiter = AsyncRateLimiter(args.tcp_rps)
        host_sems = {}
        new_file = not ckpt.exists() or ckpt.stat().st_size == 0

        fh = open(ckpt, "a", encoding="utf-8", newline="")
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        if new_file:
            writer.writeheader()
            fh.flush()

        queue = asyncio.Queue(maxsize=args.concurrency * 3)
        stats = {
            "done": 0,
            "loaded": 0,
            "loaded_https_cert": 0,
            "loaded_200_cert": 0,
            "any_cert": 0,
        }
        buf = []
        t0 = time.monotonic()

        async def producer():
            for it in todo:
                await queue.put(it)
            for _ in range(args.concurrency):
                await queue.put(None)

        async def worker():
            while True:
                item = await queue.get()
                if item is None:
                    queue.task_done()
                    return
                idx, url, cc_st = item
                res = await fetch_url_pageload(
                    url=url,
                    ssl_ctx=ssl_ctx,
                    dns_cache=dns_cache,
                    tcp_limiter=tcp_limiter,
                    host_sems=host_sems,
                    max_per_host=args.max_per_host,
                    total_timeout=args.timeout,
                    max_redirects=args.max_redirects,
                    read_body=not args.headers_only,
                )
                row = {
                    "idx": idx,
                    "url": url,
                    "orig_https": url.startswith("https://"),
                    "cc_status": cc_st,
                    **res,
                }
                buf.append(row)
                stats["done"] += 1
                if res["ok"]:
                    stats["loaded"] += 1
                    if res["has_cert"]:
                        stats["loaded_https_cert"] += 1
                        if res["http_status"] == 200:
                            stats["loaded_200_cert"] += 1
                if res["has_cert"]:
                    stats["any_cert"] += 1

                if len(buf) >= args.flush_every:
                    writer.writerows(buf)
                    buf.clear()
                    fh.flush()

                if stats["done"] % args.log_every == 0 or stats["done"] == len(todo):
                    el = max(time.monotonic() - t0, 0.001)
                    d = stats["done"]
                    rate = d / el
                    eta_m = (len(todo) - d) / rate / 60.0 if rate > 0 else 0.0
                    print(
                        f"  [{d:,}/{len(todo):,}] rate={rate:.0f} URL/s | "
                        f"loaded+HTTPS={100 * stats['loaded_https_cert'] / d:.1f}% | "
                        f"HTTP200+HTTPS={100 * stats['loaded_200_cert'] / d:.1f}% | "
                        f"anyCert={100 * stats['any_cert'] / d:.1f}% | ETA={eta_m:.1f}m",
                        flush=True,
                    )
                queue.task_done()

        try:
            prod_task = asyncio.create_task(producer())
            workers = [asyncio.create_task(worker()) for _ in range(args.concurrency)]
            await prod_task
            await asyncio.gather(*workers)
            if buf:
                writer.writerows(buf)
                buf.clear()
                fh.flush()
        finally:
            fh.close()
            dns_cache.close()

    # Tổng hợp kết quả sau khi hoàn tất
    summarize_pageload_csv(ckpt, args.tag)


ORG_RULES = [
    (r"let'?s encrypt|internet security research group", "Let's Encrypt"),
    (r"google trust", "Google Trust Services"),
    (r"cloudflare", "Cloudflare"),
    (r"cpanel", "cPanel"),
    (r"sectigo|comodo", "Sectigo"),
    (r"digicert", "DigiCert"),
    (r"godaddy|starfield", "GoDaddy"),
    (r"amazon", "Amazon"),
    (r"zerossl", "ZeroSSL"),
    (r"globalsign", "GlobalSign"),
]
PAPER = {
    "Let's Encrypt": 62,
    "Cloudflare": 12,
    "cPanel": 5,
    "Sectigo": 5,
    "DigiCert": 4,
    "Google Trust Services": 4,
    "GoDaddy": 2,
    "Amazon": 1,
    "ZeroSSL": 1,
    "GlobalSign": 1,
    "Other": 3,
}


def _group_ca(org: str) -> str:
    o = (org or "").lower()
    for pat, name in ORG_RULES:
        if re.search(pat, o):
            return name
    return "Other"


def summarize_pageload_csv(ckpt: Path, tag: str):
    total = 0
    err_counts = Counter()
    code_counts = Counter()
    # 3 định nghĩa chuẩn cho tải trang 10 giây:
    #   L1: Tải trang hoàn tất trong 10s + kết nối cuối HTTPS có cert (bất kể HTTP status 200/403/404...)
    #   L2: Tải trang hoàn tất trong 10s + HTTP 200 + kết nối cuối HTTPS có cert (nghiêm ngặt nhất)
    #   L3: Bắt được cert HTTPS trong 10s (kể cả body timeout sau khi đã bắt tay TLS)
    sets = {"L1_loaded_https": [], "L2_http200_https": [], "L3_any_https_cert": []}
    meta = {"tls13": 0, "acme": 0, "le398": 0, "sct": 0, "self_signed": 0, "expired": 0, "n_l1": 0}

    with open(ckpt, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            total += 1
            ok = row["ok"] == "True"
            has_cert = row["has_cert"] == "True"
            st = int(row["http_status"] or 0)
            iss_o = row["issuer_o"] or ""
            if row["error"]:
                err_counts[row["error"]] += 1
            if st:
                code_counts[st] += 1
            if has_cert:
                sets["L3_any_https_cert"].append(iss_o)
                if ok:
                    sets["L1_loaded_https"].append(iss_o)
                    meta["n_l1"] += 1
                    if row["tls_version"] == "TLSv1.3":
                        meta["tls13"] += 1
                    vd = int(row["validity_days"] or 0)
                    if 0 < vd <= 100:
                        meta["acme"] += 1
                    if 0 < vd <= 398:
                        meta["le398"] += 1
                    if row["has_sct"] == "True":
                        meta["sct"] += 1
                    if row["is_self_signed"] == "True":
                        meta["self_signed"] += 1
                    if row["is_expired"] == "True":
                        meta["expired"] += 1
                    if st == 200:
                        sets["L2_http200_https"].append(iss_o)

    print("\n" + "=" * 78, flush=True)
    print(f"TỔNG HỢP LIVE PAGE LOAD (TIMEOUT 10s) — {tag} ({total:,} URL)", flush=True)
    print(f"  Top HTTP status : {code_counts.most_common(6)}", flush=True)
    print(f"  Top lỗi         : {err_counts.most_common(6)}", flush=True)

    summary_json = {"tag": tag, "total_urls": total, "top_http_status": dict(code_counts.most_common(10)), "top_errors": dict(err_counts.most_common(10)), "variants": {}}
    for k_name, issuers in sets.items():
        n = len(issuers)
        c = Counter(_group_ca(o) for o in issuers)
        uniq_o = len({o.strip().lower() for o in issuers if o.strip()})
        pct_ret = 100.0 * n / max(1, total)
        print(f"\n--- {k_name}: {n:,}/{total:,} ({pct_ret:.2f}%) | issuer_o duy nhất: {uniq_o:,} (bài báo: 48.7%) ---", flush=True)
        shares = {}
        for ca in PAPER:
            p = round(100.0 * c.get(ca, 0) / n, 2) if n else 0.0
            shares[ca] = p
            print(f"  {ca:22s} {p:6.2f}%   (paper {PAPER[ca]}%)", flush=True)
        hhi = round(sum(v ** 2 for v in shares.values()), 1)
        print(f"  HHI = {hhi:.1f}", flush=True)
        summary_json["variants"][k_name] = {
            "count": n,
            "pct_of_total": round(pct_ret, 2),
            "unique_issuer_o": uniq_o,
            "hhi": hhi,
            "shares": shares,
        }

    nl1 = max(1, meta["n_l1"])
    summary_json["l1_security_metrics"] = {
        "tls13_pct": round(100.0 * meta["tls13"] / nl1, 2),
        "acme_le100d_pct": round(100.0 * meta["acme"] / nl1, 2),
        "compliant_le398d_pct": round(100.0 * meta["le398"] / nl1, 2),
        "ct_sct_pct": round(100.0 * meta["sct"] / nl1, 2),
        "self_signed_pct": round(100.0 * meta["self_signed"] / nl1, 2),
        "expired_pct": round(100.0 * meta["expired"] / nl1, 2),
    }
    out_json = OUT_DIR / f"pageload_{tag}_tong_hop.json"
    out_json.write_text(json.dumps(summary_json, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[OK] Đã lưu tổng hợp JSON -> {out_json}", flush=True)
    print("=" * 78, flush=True)


def main():
    ap = argparse.ArgumentParser(description="Quét tải trang sống (Live Page Load 10s + redirect + X.509 cert)")
    ap.add_argument("--input", required=True, help="Đường dẫn file TSV danh sách URL")
    ap.add_argument("--tag", required=True, help="Nhãn đặt tên file đầu ra")
    ap.add_argument("--limit", type=int, default=0, help="Giới hạn N URL mẫu kiểm chuẩn (0 = toàn bộ)")
    ap.add_argument("--concurrency", type=int, default=200, help="Số kết nối đồng thời (mặc định: 200)")
    ap.add_argument("--dns-workers", type=int, default=28, help="Số luồng phân giải DNS (mặc định: 28)")
    ap.add_argument("--dns-rps", type=float, default=45.0, help="Giới hạn tốc độ truy vấn DNS/giây (tránh nghẽn router)")
    ap.add_argument("--tcp-rps", type=float, default=140.0, help="Giới hạn tốc độ mở kết nối TCP mới/giây")
    ap.add_argument("--max-per-host", type=int, default=2, help="Số kết nối đồng thời tối đa tới cùng 1 host")
    ap.add_argument("--timeout", type=float, default=10.0, help="Giới hạn tải trang mỗi URL (giây, bài báo = 10s)")
    ap.add_argument("--max-redirects", type=int, default=5, help="Số bước redirect tối đa")
    ap.add_argument("--headers-only", action="store_true", help="Chỉ đọc status + headers (mặc định: đọc cả thân trang <=256KB)")
    ap.add_argument("--flush-every", type=int, default=2000)
    ap.add_argument("--log-every", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    asyncio.run(run_scan(args))


if __name__ == "__main__":
    main()
