"""Lấy mẫu ngẫu nhiên URL từ Common Crawl CDX (hỗ trợ cache cluster.idx local và loại trừ khối trùng lặp).

Ví dụ chạy tạo 3 tập 1M URL rời nhau hoàn toàn với mẫu 1 (seed=42):
  .\\.venv\\Scripts\\python.exe src\\lay_mau_common_crawl.py --target 1000000 --blocks 5000 --seed 101 ^
      --out data\\input\\common_crawl_1m_run2.tsv ^
      --exclude-blocks data\\input\\common_crawl_1m_v2.blocks5000_seed42.json
"""
import argparse
import gzip
import json
import os
import random
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

DEFAULT_CRAWL = "CC-MAIN-2023-06"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ATTT-research/1.0"

_thread_local = threading.local()
_rate_lock = threading.Lock()
_next_req_time = 0.0
_cooldown_until = 0.0
_MAX_RPS = 9.5  # Giữ nhịp ổn định dưới ngưỡng chặn burst WAF của CloudFront

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT_DIR / "data" / "input" / "common_crawl_1m_v2.tsv"
DEFAULT_IDX_CACHE_DIR = ROOT_DIR / "data" / "input" / "cc_cache"


def _get_session() -> requests.Session:
    """Trả về requests.Session tái sử dụng kết nối TCP/TLS (HTTP Keep-Alive) cho mỗi worker thread."""
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=8, pool_maxsize=8, max_retries=0)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        sess.headers.update({
            "User-Agent": USER_AGENT,
            "Connection": "keep-alive",
        })
        _thread_local.session = sess
    return sess


def _wait_for_slot():
    """Đảm bảo các worker không bắn burst vượt ngưỡng WAF và cùng chờ khi đang trong thời gian cooldown."""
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
    """Kích hoạt tạm dừng toàn cục khi CloudFront trả về 403/429/503."""
    global _cooldown_until
    with _rate_lock:
        target = time.time() + seconds
        if target > _cooldown_until:
            _cooldown_until = target
            print(f"  [CloudFront throttle] Tạm nghỉ {seconds:.0f}s để làm mới cửa sổ rate-limit...", flush=True)


def get(url: str, byte_range=None, retries: int = 8, timeout=(10, 45)):
    """Tải `url` (hoặc chỉ đoạn byte (offset, length) nếu có). Trả về bytes, hoặc None nếu lỗi."""
    headers = {}
    if byte_range:
        off, length = byte_range
        headers["Range"] = f"bytes={off}-{off + length - 1}"
    sess = _get_session()
    for attempt in range(retries):
        _wait_for_slot()
        try:
            resp = sess.get(url, headers=headers, timeout=timeout)
            if resp.status_code in (200, 206):
                return resp.content
            if resp.status_code in (403, 429, 500, 502, 503, 504):
                cd = min(60.0, 12.0 * (1.5 ** attempt)) + random.uniform(0.5, 2.5)
                _trigger_cooldown(cd)
                continue
            return None
        except Exception:
            if attempt >= 1:
                try:
                    sess.close()
                except Exception:
                    pass
                _thread_local.session = None
                sess = _get_session()
            time.sleep(1.5 * (attempt + 1) + random.uniform(0.1, 0.8))
    return None


def ensure_cluster_idx(base_url: str, idx_cache: Path, retries: int = 3) -> Path:
    """Tải cluster.idx (~151 MB) một lần duy nhất về máy để dùng chung cho các lần lấy mẫu."""
    if idx_cache.exists() and idx_cache.stat().st_size > 10_000_000:
        print(
            f"Dùng cluster.idx đã lưu cục bộ: {idx_cache} ({idx_cache.stat().st_size / 1e6:.1f} MB)",
            flush=True,
        )
        return idx_cache

    idx_cache.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = idx_cache.with_suffix(idx_cache.suffix + ".tmp")
    sess = _get_session()
    for attempt in range(retries):
        t0 = time.time()
        try:
            print(f"Đang tải cluster.idx về cache cục bộ ({idx_cache.name})...", flush=True)
            with sess.get(base_url + "cluster.idx", stream=True, timeout=(15, 240)) as resp:
                resp.raise_for_status()
                expected = int(resp.headers.get("Content-Length", "0") or "0")
                written = 0
                with open(tmp_path, "wb") as out_fh:
                    for chunk in resp.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            out_fh.write(chunk)
                            written += len(chunk)
                if expected > 0 and written != expected:
                    raise IOError(f"Thiếu byte: {written:,} / {expected:,}")
            os.replace(tmp_path, idx_cache)
            print(
                f"Đã lưu cluster.idx cục bộ ({written / 1e6:.1f} MB) trong {time.time() - t0:.1f}s",
                flush=True,
            )
            return idx_cache
        except Exception as e:
            print(f"Lỗi tải cluster.idx (lần {attempt + 1}/{retries}): {e}", flush=True)
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except Exception:
                    pass
            time.sleep(5)
    raise RuntimeError("Không tải được cluster.idx từ Common Crawl")


def load_excluded_block_keys(paths) -> set:
    """Đọc danh sách khóa khối (fname:offset) cần loại trừ từ các file blocks JSON của lần chạy trước."""
    excluded = set()
    for p_str in paths or []:
        p = Path(p_str)
        if not p.exists():
            print(f"[Cảnh báo] Không thấy file loại trừ khối: {p}", flush=True)
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        before = len(excluded)
        for b in data:
            if isinstance(b, (list, tuple)) and len(b) >= 2:
                excluded.add(f"{b[0]}:{b[1]}")
        print(f"Đã nạp {len(excluded) - before:,} khối loại trừ từ {p.name}", flush=True)
    return excluded


def reservoir_blocks_from_file(idx_path: Path, k: int, rnd: random.Random, excluded_keys: set):
    """Chọn ngẫu nhiên đều k khối từ cluster.idx cục bộ bằng reservoir sampling, bỏ qua khối trong excluded_keys."""
    sample, eligible, skipped = [], 0, 0
    t0 = time.time()
    with open(idx_path, "rb") as fh:
        for raw in fh:
            if not raw:
                continue
            parts = raw.decode("utf-8", "replace").split("\t")
            if len(parts) < 4:
                continue
            fname, off_s, len_s = parts[1], parts[2], parts[3]
            b_key = f"{fname}:{off_s}"
            if b_key in excluded_keys:
                skipped += 1
                continue
            blk = (fname, int(off_s), int(len_s))
            eligible += 1
            if len(sample) < k:
                sample.append(blk)
            else:
                j = rnd.randrange(eligible)
                if j < k:
                    sample[j] = blk
    el = time.time() - t0
    print(
        f"Đã quét {eligible + skipped:,} khối từ {idx_path.name} trong {el:.1f}s "
        f"(bỏ qua {skipped:,} khối đã dùng) -> chọn {len(sample):,} khối mới",
        flush=True,
    )
    return sample


def fetch_block(base_url: str, item, per_block: int, seed: int):
    fname, off, length = item
    data = get(base_url + fname, (off, length))
    if not data:
        return None
    try:
        lines = gzip.decompress(data).decode("utf-8", "replace").splitlines()
    except Exception:
        return None
    rnd = random.Random(f"{seed}{fname}{off}")
    rnd.shuffle(lines)
    out = []
    local_seen = set()
    for ln in lines:
        try:
            js = json.loads(ln.split(" ", 2)[2])
        except Exception:
            continue
        url = js.get("url", "")
        if url not in local_seen and url.startswith(("http://", "https://")):
            local_seen.add(url)
            out.append((url, js.get("status", "")))
            if len(out) >= per_block:
                break
    return out


def main():
    global _MAX_RPS
    ap = argparse.ArgumentParser(description="Lấy mẫu ngẫu nhiên URL từ Common Crawl CDX")
    ap.add_argument("--crawl", default=DEFAULT_CRAWL, help="Mã đợt Common Crawl (mặc định: CC-MAIN-2023-06)")
    ap.add_argument("--target", type=int, default=1_000_000, help="Số lượng URL duy nhất cần lấy")
    ap.add_argument("--blocks", type=int, default=5000, help="Số khối CDX lấy mẫu")
    ap.add_argument("--workers", type=int, default=12, help="Số luồng tải song song")
    ap.add_argument("--rps", type=float, default=9.5, help="Số request tối đa/giây để tránh CloudFront WAF")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="File kết quả (.tsv); checkpoint = <out>.partial.jsonl")
    ap.add_argument("--idx-cache", default="", help="Đường dẫn cache cluster.idx cục bộ")
    ap.add_argument(
        "--exclude-blocks",
        nargs="*",
        default=[],
        help="Danh sách file .blocks*.json của các lần chạy trước để đảm bảo rời nhau hoàn toàn",
    )
    ap.add_argument("--retry-waves", type=int, default=2, help="Số vòng tự động thử lại các khối lỗi")
    a = ap.parse_args()

    _MAX_RPS = a.rps
    base_url = f"https://data.commoncrawl.org/cc-index/collections/{a.crawl}/indexes/"
    out = Path(a.out)
    partial = out.with_suffix(".partial.jsonl")
    idx_cache = Path(a.idx_cache) if a.idx_cache else (DEFAULT_IDX_CACHE_DIR / f"{a.crawl}.cluster.idx")

    # 1. Nạp checkpoint trước để tận dụng toàn bộ khối đã tải thành công
    seen, finished = {}, set()
    out.parent.mkdir(parents=True, exist_ok=True)
    if partial.exists():
        with open(partial, encoding="utf-8") as fh:
            for ln in fh:
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                finished.add(rec["b"])
                for url, st in rec["u"]:
                    seen.setdefault(url, st)
        print(f"Tiếp tục từ checkpoint: đã có {len(finished):,} khối, {len(seen):,} URL", flush=True)

    # 2. Chọn hoặc nạp danh sách khối CDX (đảm bảo không trùng với --exclude-blocks)
    rnd = random.Random(a.seed)
    key = lambda b: f"{b[0]}:{b[1]}"
    blocks_cache = out.with_suffix(f".blocks{a.blocks}_seed{a.seed}.json")
    blocks8000_cache = out.with_suffix(f".blocks8000_seed{a.seed}.json")

    if blocks_cache.exists():
        blocks = [tuple(b) for b in json.loads(blocks_cache.read_text(encoding="utf-8"))]
        print(f"Dùng danh sách khối đã lưu: {len(blocks):,} khối ({blocks_cache.name})", flush=True)
    elif blocks8000_cache.exists() and a.blocks <= 8000 and not a.exclude_blocks:
        all_8k = [tuple(b) for b in json.loads(blocks8000_cache.read_text(encoding="utf-8"))]
        done_blks = [b for b in all_8k if key(b) in finished]
        rem_blks = [b for b in all_8k if key(b) not in finished]
        need_more = max(0, a.blocks - len(done_blks))
        sub_rnd = random.Random(a.seed)
        chosen_rem = sub_rnd.sample(rem_blks, min(need_more, len(rem_blks)))
        blocks = done_blks + chosen_rem
        blocks_cache.write_text(json.dumps(blocks), encoding="utf-8")
        print(
            f"Đã tạo danh sách {len(blocks):,} khối từ cache 8k "
            f"(giữ {len(done_blks):,} khối đã có + {len(chosen_rem):,} khối mới)",
            flush=True,
        )
    else:
        excluded_keys = load_excluded_block_keys(a.exclude_blocks)
        idx_path = ensure_cluster_idx(base_url, idx_cache)
        blocks = reservoir_blocks_from_file(idx_path, a.blocks, rnd, excluded_keys)
        blocks_cache.write_text(json.dumps(blocks), encoding="utf-8")
        print(f"Đã lưu danh sách khối -> {blocks_cache.name}", flush=True)

    # 3. Tải các khối còn thiếu (kèm tự động thử lại nếu có khối lỗi)
    if any(key(b) not in finished for b in blocks):
        socket.getaddrinfo("data.commoncrawl.org", 443)  # kiểm tra kết nối mạng trước khi tải
    t_all = time.time()
    for wave in range(1, a.retry_waves + 2):
        todo = [b for b in blocks if key(b) not in finished]
        if not todo:
            break
        needed_urls = max(0, int(a.target * 1.06) - len(seen))
        per_block = max(int(a.target / a.blocks * 1.08) + 1, int(needed_urls / len(todo)) + 1)

        failed = 0
        done = len(finished)
        t0 = time.time()
        print(
            f"[Vòng {wave}] Tải {len(todo):,} khối CDX "
            f"({per_block} URL/khối, {a.workers} luồng Keep-Alive, nhịp {a.rps} khối/s)...",
            flush=True,
        )
        with ThreadPoolExecutor(a.workers) as ex, open(partial, "a", encoding="utf-8") as ckpt:
            futs = {ex.submit(fetch_block, base_url, b, per_block, a.seed): b for b in todo}
            for idx, f in enumerate(as_completed(futs), 1):
                res = f.result()
                if res is None:
                    failed += 1
                else:
                    b_key = key(futs[f])
                    ckpt.write(json.dumps({"b": b_key, "u": res}) + "\n")
                    finished.add(b_key)
                    for url, st in res:
                        seen.setdefault(url, st)
                    done += 1
                if idx % 100 == 0 or idx == len(todo):
                    ckpt.flush()
                    el = max(time.time() - t0, 0.001)
                    rate = idx / el
                    rem = len(todo) - idx
                    eta_m = (rem / rate) / 60 if rate > 0 else 0
                    print(
                        f"  [{done:,}/{len(blocks):,} khối | lỗi: {failed}] "
                        f"URL duy nhất: {len(seen):,} | Tốc độ: {rate:.1f} khối/s | ETA: {eta_m:.1f} phút",
                        flush=True,
                    )
        if failed == 0 or len(seen) >= int(a.target * 1.02):
            break
        print(f"  Còn {failed} khối lỗi, nghỉ 15s trước khi thử lại...", flush=True)
        time.sleep(15)

    print(
        f"Hoàn tất tải: {len(finished):,}/{len(blocks):,} khối ({time.time() - t_all:.1f}s), "
        f"tổng URL duy nhất thu được: {len(seen):,}",
        flush=True,
    )

    urls = sorted(seen)
    shuffle_rnd = random.Random(a.seed)
    shuffle_rnd.shuffle(urls)
    urls = urls[: a.target]
    with open(out, "w", encoding="utf-8") as fh:
        for u in urls:
            fh.write(f"{u}\t{seen[u]}\n")
    print(f"Đã ghi {len(urls):,} URL -> {out}", flush=True)
    if len(urls) < a.target:
        print(
            f"[Cảnh báo] Số URL thu được ({len(urls):,}) ít hơn mục tiêu ({a.target:,}). "
            f"Hãy chạy lại script để thử lại các khối lỗi.",
            flush=True,
        )


if __name__ == "__main__":
    main()
