"""Lấy mẫu ngẫu nhiên ĐỀU (Exact Uniform Reservoir Sampling) 1.000.000 URL Việt Nam (.vn)
trên TOÀN BỘ không gian tên miền .vn trong Common Crawl CDX (CC-MAIN-2023-06).

Đặc điểm kỹ thuật:
1. Toàn bộ 6.216 khối 'vn,' của CC-MAIN-2023-06 nằm gọn trong đúng 2 đoạn byte liên tiếp
   không có khoảng trống (cdx-00297.gz: 861,9 MB + cdx-00298.gz: 467,4 MB = 1,33 GB tổng).
2. Gom các khối liên tiếp thành các siêu-khối (chunk) ~10 MB -> chỉ cần ~135 HTTP Range request
   (tránh hoàn toàn ngưỡng chặn burst WAF của CloudFront và chỉ mất vài phút tải).
3. Sử dụng thuật toán Order Sampling bằng hàm băm blake2b(seed || url) kết hợp max-heap kích thước
   `target` (1.000.000):
   - Tương đương toán học 100% với lấy mẫu ngẫu nhiên đều không hoàn lại (Simple Random Sampling)
     trên TOÀN BỘ ~18–19 triệu bản ghi .vn -> triệt tiêu hoàn toàn sai lệch cụm (cluster bias).
   - Tự động khử trùng URL giữa các khối và lưu checkpoint nhẹ theo từng chunk -> ngắt giữa chừng
     chạy lại không mất dữ liệu và vẫn giữ nguyên tính chính xác toán học.

Chạy:
  .\\.venv\\Scripts\\python.exe src\\lay_mau_common_crawl_vn.py --target 1000000 --out data\\input\\common_crawl_vn_1m.tsv
"""
import argparse
import gzip
import hashlib
import heapq
import json
import random
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

DEFAULT_CRAWL = "CC-MAIN-2023-06"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ATTT-research/1.0"
MAX_U64 = (1 << 64) - 1

_thread_local = threading.local()
_rate_lock = threading.Lock()
_next_req_time = 0.0
_cooldown_until = 0.0
_MAX_RPS = 1.5

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT_DIR / "data" / "input" / "common_crawl_vn_1m.tsv"
EXISTING_VN_BLOCKS = ROOT_DIR / "data" / "input" / "common_crawl_vn_100k.CC-MAIN-2023-06_all_vn_blocks.json"


def _get_session() -> requests.Session:
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=0)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        sess.headers.update({
            "User-Agent": USER_AGENT,
            "Connection": "keep-alive",
        })
        _thread_local.session = sess
    return sess


def _wait_for_slot():
    global _next_req_time
    while True:
        now = time.time()
        if now < _cooldown_until:
            time.sleep(min(1.0, _cooldown_until - now))
            continue
        with _rate_lock:
            now = time.time()
            if now < _cooldown_until:
                continue
            wait_s = _next_req_time - now
            if wait_s <= 0:
                _next_req_time = now + (1.0 / _MAX_RPS)
                return
            _next_req_time += 1.0 / _MAX_RPS
        if wait_s > 0:
            time.sleep(wait_s)
            return


def _trigger_cooldown(seconds: float):
    global _cooldown_until
    with _rate_lock:
        target = time.time() + seconds
        if target > _cooldown_until:
            _cooldown_until = target
            print(f"  [CloudFront throttle] Tạm nghỉ {seconds:.0f}s để làm mới cửa sổ rate-limit...", flush=True)


def get_range(url: str, byte_range, retries: int = 8, timeout=(15, 180)):
    """Tải một đoạn byte (offset, length) với kiểm tra đủ độ dài và retry an toàn."""
    headers = {}
    expected_len = None
    if byte_range is not None:
        off, length = byte_range
        expected_len = length
        headers["Range"] = f"bytes={off}-{off + length - 1}"
    sess = _get_session()
    for attempt in range(retries):
        _wait_for_slot()
        try:
            resp = sess.get(url, headers=headers, timeout=timeout)
            if resp.status_code in (200, 206):
                content = resp.content
                if expected_len is None or len(content) == expected_len:
                    return content
                # Dữ liệu bị cắt ngang -> thử lại
            elif resp.status_code in (403, 429, 500, 502, 503, 504):
                cd = min(65.0, 15.0 * (1.5 ** attempt)) + random.uniform(0.5, 2.5)
                _trigger_cooldown(cd)
                continue
            else:
                return None
        except Exception:
            if attempt >= 1:
                try:
                    sess.close()
                except Exception:
                    pass
                _thread_local.session = None
                sess = _get_session()
            time.sleep(2.0 * (attempt + 1) + random.uniform(0.2, 1.0))
    return None


def _get_cluster_idx_size(idx_url: str) -> int:
    sess = _get_session()
    for attempt in range(6):
        _wait_for_slot()
        resp = sess.get(idx_url, headers={"Range": "bytes=0-0"}, timeout=(10, 30))
        if resp.status_code == 206 and "Content-Range" in resp.headers:
            return int(resp.headers["Content-Range"].split("/")[-1])
        if resp.status_code in (403, 429, 503):
            _trigger_cooldown(15.0 * (attempt + 1))
            continue
        break
    resp_head = sess.head(idx_url, timeout=(10, 30))
    resp_head.raise_for_status()
    return int(resp_head.headers["Content-Length"])


def find_vn_blocks(base_url: str, prefix: str = "vn,"):
    """Định vị toàn bộ khối CDX chứa tiền tố `prefix` ('vn,') bằng tìm kiếm nhị phân trên cluster.idx."""
    idx_url = base_url + "cluster.idx"
    t0 = time.time()
    total_size = _get_cluster_idx_size(idx_url)
    upper_bound = prefix[:-1] + chr(ord(prefix[-1]) + 1)

    lo, hi = 0, total_size
    probe_len = 8192
    print(f"Đang tìm kiếm nhị phân vùng '{prefix}' trên cluster.idx ({total_size / 1e6:.1f} MB)...", flush=True)

    while hi - lo > 65536:
        mid = (lo + hi) // 2
        chunk = get_range(idx_url, (mid, min(probe_len, total_size - mid)))
        if not chunk:
            raise RuntimeError("Không đọc được đoạn probe từ cluster.idx")
        lines = chunk.decode("utf-8", "replace").split("\n")
        if len(lines) < 3:
            probe_len *= 2
            continue
        first_key = lines[1].split("\t", 1)[0]
        if first_key < prefix:
            lo = mid
        else:
            hi = mid

    read_pos = max(0, lo - 32768)
    step_bytes = 2 * 1024 * 1024
    prev_blk = None
    matched = []
    carry = b""
    skip_first_partial = read_pos > 0
    reached_end = False

    while read_pos < total_size and not reached_end:
        length = min(step_bytes, total_size - read_pos)
        chunk = get_range(idx_url, (read_pos, length))
        if not chunk:
            raise RuntimeError(f"Lỗi đọc vùng cluster.idx tại offset {read_pos}")
        read_pos += length
        buf = carry + chunk
        if read_pos < total_size:
            last_nl = buf.rfind(b"\n")
            if last_nl == -1:
                carry = buf
                continue
            carry = buf[last_nl + 1:]
            buf = buf[:last_nl]
        else:
            carry = b""

        raw_lines = buf.split(b"\n")
        if skip_first_partial and raw_lines:
            raw_lines = raw_lines[1:]
            skip_first_partial = False

        for raw in raw_lines:
            if not raw:
                continue
            parts = raw.decode("utf-8", "replace").split("\t")
            if len(parts) < 4:
                continue
            surt_ts = parts[0]
            blk = (parts[1], int(parts[2]), int(parts[3]))
            if surt_ts < prefix:
                prev_blk = blk
            elif surt_ts < upper_bound:
                matched.append(blk)
            else:
                reached_end = True
                break

    blocks = ([prev_blk] if prev_blk else []) + matched
    dedup_blocks = list(dict.fromkeys(blocks))
    print(f"Đã định vị {len(dedup_blocks):,} khối CDX chứa '{prefix}' trong {time.time() - t0:.1f}s", flush=True)
    return dedup_blocks


def group_blocks_into_chunks(blocks, max_chunk_bytes: int = 10 * 1024 * 1024):
    """Gộp các khối CDX liên tiếp cùng file thành các siêu-khối ~10 MB để giảm mạnh số HTTP request."""
    chunks = []
    cur = []
    cur_bytes = 0
    for b in blocks:
        fname, off, length = b
        if cur:
            prev_f, prev_off, prev_len = cur[-1]
            contiguous = (fname == prev_f) and (prev_off + prev_len == off)
            if not contiguous or (cur_bytes + length > max_chunk_bytes):
                chunks.append(cur)
                cur = []
                cur_bytes = 0
        cur.append(b)
        cur_bytes += length
    if cur:
        chunks.append(cur)
    return chunks


def url_priority(url: str, seed_bytes: bytes) -> int:
    """Tính khóa ưu tiên ngẫu nhiên đều 64-bit cố định theo (seed, url) cho thuật toán Order Sampling."""
    digest = hashlib.blake2b(url.encode("utf-8"), digest_size=8, person=seed_bytes).digest()
    return struct.unpack("<Q", digest)[0]


def is_vn_url(url: str):
    """Kiểm tra URL hợp lệ thuộc tên miền .vn; trả về host viết thường hoặc '' nếu không hợp lệ."""
    if not url.startswith(("http://", "https://")):
        return ""
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return host if host.endswith(".vn") else ""


def fetch_and_parse_chunk(base_url: str, chunk_blocks, seed_bytes: bytes, cutoff_fn, prefix: str = "vn,"):
    """Tải 1 siêu-khối ~10 MB bằng 1 HTTP Range request, giải nén từng khối gzip và lọc ứng viên < cutoff."""
    fname = chunk_blocks[0][0]
    start_off = chunk_blocks[0][1]
    total_len = sum(b[2] for b in chunk_blocks)

    raw_bytes = get_range(base_url + fname, (start_off, total_len))
    if raw_bytes is None:
        return None

    cursor = 0
    total_vn_records = 0
    chunk_hosts = set()
    candidates = []  # (prio, url, status)
    local_seen = set()

    for _bf, _boff, blen in chunk_blocks:
        gz_part = raw_bytes[cursor: cursor + blen]
        cursor += blen
        try:
            text = gzip.decompress(gz_part).decode("utf-8", "replace")
        except Exception:
            continue
        cur_cutoff = cutoff_fn()
        for ln in text.splitlines():
            if not ln.startswith(prefix):
                continue
            sp = ln.split(" ", 2)
            if len(sp) < 3:
                continue
            try:
                js = json.loads(sp[2])
            except Exception:
                continue
            url = js.get("url", "")
            host = is_vn_url(url)
            if not host:
                continue
            total_vn_records += 1
            chunk_hosts.add(host)
            if url in local_seen:
                continue
            prio = url_priority(url, seed_bytes)
            if prio <= cur_cutoff:
                local_seen.add(url)
                candidates.append((prio, url, js.get("status", "")))

    return {
        "records": total_vn_records,
        "hosts": chunk_hosts,
        "candidates": candidates,
        "bytes": total_len,
    }


def main():
    global _MAX_RPS
    ap = argparse.ArgumentParser(
        description="Lấy mẫu ngẫu nhiên đều 1M URL .vn trên toàn bộ 6.216 khối vn, của Common Crawl CDX"
    )
    ap.add_argument("--crawl", default=DEFAULT_CRAWL, help="Mã đợt Common Crawl (mặc định: CC-MAIN-2023-06)")
    ap.add_argument("--target", type=int, default=1_000_000, help="Số URL .vn duy nhất cần lấy")
    ap.add_argument("--chunk-mb", type=float, default=10.0, help="Kích thước mỗi siêu-khối tải (MB)")
    ap.add_argument("--workers", type=int, default=2, help="Số luồng tải song song (2–3 luồng tránh WAF)")
    ap.add_argument("--rps", type=float, default=1.5, help="Tốc độ tối đa (request/giây)")
    ap.add_argument("--seed", type=int, default=42, help="Seed cố định cho hàm băm chọn mẫu")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Đường dẫn file TSV đầu ra")
    ap.add_argument("--blocks-json", default="", help="Đường dẫn cache danh sách toàn bộ khối .vn")
    a = ap.parse_args()

    _MAX_RPS = a.rps
    base_url = f"https://data.commoncrawl.org/cc-index/collections/{a.crawl}/indexes/"
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    ckpt_path = out.with_suffix(".full_reservoir.ckpt.jsonl")
    meta_path = out.with_suffix(".stats.json")

    # Tái sử dụng cache toàn bộ khối .vn nếu đã tồn tại
    if a.blocks_json:
        blocks_cache = Path(a.blocks_json)
    elif a.crawl == DEFAULT_CRAWL and EXISTING_VN_BLOCKS.exists():
        blocks_cache = EXISTING_VN_BLOCKS
    else:
        blocks_cache = out.with_suffix(f".{a.crawl}_all_vn_blocks.json")

    if blocks_cache.exists():
        all_vn_blocks = [tuple(b) for b in json.loads(blocks_cache.read_text(encoding="utf-8"))]
        print(f"Dùng danh sách toàn bộ khối .vn: {len(all_vn_blocks):,} khối ({blocks_cache.name})", flush=True)
    else:
        all_vn_blocks = find_vn_blocks(base_url, prefix="vn,")
        blocks_cache.write_text(json.dumps(all_vn_blocks), encoding="utf-8")

    chunks = group_blocks_into_chunks(all_vn_blocks, max_chunk_bytes=int(a.chunk_mb * 1024 * 1024))
    total_mb = sum(b[2] for b in all_vn_blocks) / 1e6
    print(
        f"Đã gộp {len(all_vn_blocks):,} khối ({total_mb:.1f} MB) thành {len(chunks):,} siêu-khối "
        f"(~{a.chunk_mb:.0f} MB/request)",
        flush=True,
    )

    # Khóa person 16 byte cho blake2b (đảm bảo ngẫu nhiên đều cố định theo seed)
    seed_bytes = f"vn_srs_{a.seed}".encode("utf-8")[:16].ljust(16, b"_")

    # Max-heap kích thước <= target: mỗi phần tử là (-prio, url, status)
    heap = []
    in_heap = {}  # url -> status
    done_chunks = set()
    total_vn_records = 0
    all_vn_hosts = set()
    heap_lock = threading.Lock()

    def current_cutoff() -> int:
        with heap_lock:
            if len(heap) < a.target:
                return MAX_U64
            return -heap[0][0]

    def push_candidate(prio: int, url: str, st: str) -> bool:
        """Đẩy ứng viên vào max-heap (gọi bên trong heap_lock). Trả về True nếu URL được nhận."""
        if url in in_heap:
            return False
        if len(heap) < a.target:
            heapq.heappush(heap, (-prio, url, st))
            in_heap[url] = st
            return True
        if prio < -heap[0][0]:
            _old_neg, old_url, _old_st = heapq.heapreplace(heap, (-prio, url, st))
            in_heap.pop(old_url, None)
            in_heap[url] = st
            return True
        return False

    # 1. Khôi phục từ checkpoint nếu có
    if ckpt_path.exists():
        t_r = time.time()
        with open(ckpt_path, encoding="utf-8") as fh:
            for ln in fh:
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                done_chunks.add(rec["c"])
                total_vn_records += rec.get("n", 0)
                for h in rec.get("h", ()):
                    all_vn_hosts.add(h)
                for prio, url, st in rec.get("u", ()):
                    push_candidate(prio, url, st)
        print(
            f"Tiếp tục từ checkpoint ({time.time() - t_r:.1f}s): "
            f"{len(done_chunks):,}/{len(chunks):,} siêu-khối, "
            f"heap={len(heap):,}/{a.target:,} URL, tổng bản ghi .vn={total_vn_records:,}, "
            f"host .vn duy nhất={len(all_vn_hosts):,}",
            flush=True,
        )

    # 2. Tải & xử lý các siêu-khối còn lại (có thử lại nếu chunk nào lỗi)
    if len(done_chunks) < len(chunks):
        socket.getaddrinfo("data.commoncrawl.org", 443)  # kiểm tra kết nối mạng trước khi tải
    t0 = time.time()
    bytes_downloaded = 0
    for wave in range(1, 4):
        todo_indices = [i for i in range(len(chunks)) if i not in done_chunks]
        if not todo_indices:
            break
        failed = []
        print(
            f"\n[Vòng {wave}] Tải {len(todo_indices):,} siêu-khối .vn "
            f"({a.workers} luồng, nhịp {a.rps} req/s)...",
            flush=True,
        )
        with ThreadPoolExecutor(max_workers=a.workers) as ex, open(ckpt_path, "a", encoding="utf-8") as ckpt:
            # Giới hạn số future đang xếp hàng để cutoff co lại đều và không tốn RAM đệm
            idx_iter = iter(todo_indices)
            in_flight = {}

            def submit_next():
                try:
                    ci = next(idx_iter)
                except StopIteration:
                    return False
                fut = ex.submit(fetch_and_parse_chunk, base_url, chunks[ci], seed_bytes, current_cutoff)
                in_flight[fut] = ci
                return True

            for _ in range(min(len(todo_indices), a.workers * 2)):
                submit_next()

            completed_in_wave = 0
            while in_flight:
                # Chờ từng future xong
                done_futs = [f for f in list(in_flight) if f.done()]
                if not done_futs:
                    time.sleep(0.05)
                    continue
                for f in done_futs:
                    ci = in_flight.pop(f)
                    submit_next()
                    completed_in_wave += 1
                    try:
                        res = f.result()
                    except Exception:
                        res = None
                    if res is None:
                        failed.append(ci)
                        print(f"  [Lỗi] Siêu-khối #{ci} thất bại, sẽ thử lại sau.", flush=True)
                        continue

                    bytes_downloaded += res["bytes"]
                    kept = []
                    with heap_lock:
                        total_vn_records += res["records"]
                        new_hosts = [h for h in res["hosts"] if h not in all_vn_hosts]
                        all_vn_hosts.update(new_hosts)
                        for prio, url, st in res["candidates"]:
                            if push_candidate(prio, url, st):
                                kept.append((prio, url, st))
                    done_chunks.add(ci)
                    ckpt.write(
                        json.dumps(
                            {"c": ci, "n": res["records"], "h": new_hosts, "u": kept},
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                    if completed_in_wave % 5 == 0 or completed_in_wave == len(todo_indices):
                        ckpt.flush()
                        el = max(time.time() - t0, 0.001)
                        mb_s = (bytes_downloaded / 1e6) / el
                        rate = completed_in_wave / el
                        rem = len(todo_indices) - completed_in_wave
                        eta_m = (rem / rate) / 60 if rate > 0 else 0
                        print(
                            f"  [{len(done_chunks):,}/{len(chunks):,} siêu-khối | lỗi: {len(failed)}] "
                            f"bản ghi .vn: {total_vn_records:,} | host .vn: {len(all_vn_hosts):,} | "
                            f"mẫu: {len(heap):,} | {mb_s:.1f} MB/s | ETA: {eta_m:.1f} phút",
                            flush=True,
                        )
        if not failed:
            break
        print(f"Còn {len(failed)} siêu-khối lỗi, nghỉ 15s trước khi thử lại...", flush=True)
        time.sleep(15)

    # 3. Xuất file TSV kết quả (xáo trộn theo seed)
    if len(done_chunks) < len(chunks):
        print(
            f"[Cảnh báo] Mới hoàn thành {len(done_chunks)}/{len(chunks)} siêu-khối. "
            f"Hãy chạy lại script để tải nốt các siêu-khối lỗi nhằm đảm bảo lấy mẫu toàn tập.",
            flush=True,
        )

    final_items = [(url, st) for _neg, url, st in heap]
    final_items.sort(key=lambda x: x[0])
    shuffle_rnd = random.Random(a.seed)
    shuffle_rnd.shuffle(final_items)

    with open(out, "w", encoding="utf-8") as fh:
        for u, st in final_items:
            fh.write(f"{u}\t{st}\n")

    # 4. Thống kê chi tiết toàn tập & mẫu
    sample_hosts = {(urlsplit(u).hostname or "").lower().rstrip(".") for u, _ in final_items}
    sample_hosts.discard("")
    n_urls = len(final_items)
    n_https = sum(1 for u, _ in final_items if u.startswith("https://"))
    n_200 = sum(1 for _, st in final_items if st == "200")

    def count_suffix(hosts_set, suffix):
        return sum(1 for h in hosts_set if h.endswith(suffix))

    stats = {
        "crawl": a.crawl,
        "seed": a.seed,
        "total_vn_blocks": len(all_vn_blocks),
        "chunks_done": len(done_chunks),
        "chunks_total": len(chunks),
        "corpus_vn_records": total_vn_records,
        "corpus_unique_vn_hosts": len(all_vn_hosts),
        "sample_urls": n_urls,
        "sample_https_urls": n_https,
        "sample_http200_urls": n_200,
        "sample_unique_hosts": len(sample_hosts),
        "sample_hosts_by_zone": {
            ".com.vn": count_suffix(sample_hosts, ".com.vn"),
            ".edu.vn": count_suffix(sample_hosts, ".edu.vn"),
            ".gov.vn": count_suffix(sample_hosts, ".gov.vn"),
            ".org.vn": count_suffix(sample_hosts, ".org.vn"),
            ".net.vn": count_suffix(sample_hosts, ".net.vn"),
            ".vn_other": len(sample_hosts)
            - sum(
                count_suffix(sample_hosts, s)
                for s in (".com.vn", ".edu.vn", ".gov.vn", ".org.vn", ".net.vn")
            ),
        },
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    meta_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n" + "=" * 78, flush=True)
    print(f"[HOÀN TẤT] Đã ghi {n_urls:,} URL .vn -> {out}", flush=True)
    print(f"  - Thời gian chạy           : {time.time() - t0:.1f}s ({len(done_chunks)}/{len(chunks)} siêu-khối)", flush=True)
    print(f"  - Toàn bộ tổng thể .vn     : {total_vn_records:,} bản ghi | {len(all_vn_hosts):,} host .vn duy nhất", flush=True)
    print(f"  - Tỷ lệ URL https://       : {n_https:,}/{n_urls:,} ({100 * n_https / max(1, n_urls):.1f}%)", flush=True)
    print(f"  - Tỷ lệ URL HTTP 200       : {n_200:,}/{n_urls:,} ({100 * n_200 / max(1, n_urls):.1f}%)", flush=True)
    print(f"  - Số Host .vn trong mẫu    : {len(sample_hosts):,} (TB {n_urls / max(1, len(sample_hosts)):.2f} URL/host)", flush=True)
    z = stats["sample_hosts_by_zone"]
    print(
        f"    + .com.vn: {z['.com.vn']:,} | .edu.vn: {z['.edu.vn']:,} | .gov.vn: {z['.gov.vn']:,} | "
        f".org.vn: {z['.org.vn']:,} | .net.vn: {z['.net.vn']:,} | .vn khác: {z['.vn_other']:,}",
        flush=True,
    )
    print(f"  - Thống kê JSON            : {meta_path}", flush=True)
    print("=" * 78, flush=True)


if __name__ == "__main__":
    main()
