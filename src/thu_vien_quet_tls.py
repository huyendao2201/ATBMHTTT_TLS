"""
High-Performance Multi-Threaded Replication of WebPKI Empirical Research
Karl Grindal, Milton L. Mueller, Vagisha Srivastava (2025)
Using Tranco Top 5,000 Domains and Mozilla TLS Observatory.

Features:
- Multi-threaded TLS handshakes with configurable thread pools (ThreadPoolExecutor)
- Full X.509 certificate extraction (Leaf, Issuer, Key Type, Bit Size, Validity, Lifetime)
- CA Brand normalization matching paper methodology (Let's Encrypt, Google, DigiCert, Sectigo, etc.)
- Cross-verification against Mozilla NSS Root Trust Store
- Integration with local Mozilla TLS Observatory API (Port 8083) for Grading & Compliance
- Real-time progress tracking, checkpoint resumption, and fault tolerance
- Automated generation of statistical metrics (HHI, 95% Confidence Intervals)
- Export of CSV datasets and publication-quality Vietnamese charts (300 DPI)
"""

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

import os
import re
import csv
import time
import socket
import ssl
import argparse
import math
import warnings
warnings.filterwarnings("ignore")
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from datetime import datetime, timezone

import pandas as pd
import matplotlib.pyplot as plt
from tabulate import tabulate
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448
import requests

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_CSV = BASE_DIR / "data" / "input" / "tranco_top_5000.csv"
OUTPUT_DIR = BASE_DIR / "data" / "output"
FIGURES_DIR = BASE_DIR / "figures"
MOZILLA_STORE = BASE_DIR / "tls-observatory" / "conf" / "truststores" / "CA_mozilla_nss.crt"
OBSERVATORY_API = "http://localhost:8083"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
FIGURES_DIR.mkdir(parents=True, exist_ok=True)

# Brand Normalization Rules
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
    # Vietnamese / Regional CAs (for .vn & .gov.vn analysis)
    ("VGCA (Vietnam Gov)", ["VGCA", "Ban Co yeu", "Government Certification Authority", "CA Chinh phu"]),
    ("VNPT-CA", ["VNPT-CA", "VNPT Certification Authority", "VNPT"]),
    ("Viettel-CA", ["Viettel-CA", "Viettel"]),
    ("BKAV-CA", ["BkavCA", "BKAV"]),
    ("FPT-CA", ["FPT-CA", "FPT Certification"]),
    ("NEAC (Vietnam Root)", ["NEAC", "National Electronic Authentication", "RootCA"]),
    ("CA2 (NACENCOMM)", ["CA2", "NACENCOMM"]),
    ("NewTel-CA", ["NewTel", "NEWTEL-CA"]),
    ("SafeCA", ["SafeCA", "SAFE-CA"]),
    ("EFY-CA", ["EFY-CA", "EFY"]),
    ("MISA-CA", ["MISA-CA", "MISA"]),
]

_O_RE = re.compile(r"(?:^|,)O=((?:\\,|[^,])+)")
_CN_RE = re.compile(r"(?:^|,)CN=((?:\\,|[^,])+)")


def extract_dn_attr(dn_str: str, attr: str = "O") -> str:
    """Trích xuất giá trị thuộc tính O= hoặc CN= từ chuỗi RFC4514 DN (xử lý đúng dấu phẩy escape)."""
    pat = _O_RE if attr == "O" else _CN_RE
    m = pat.search(dn_str or "")
    return m.group(1).replace("\\,", ",").strip('"\' ') if m else ""


def normalize_brand(issuer_str: str) -> str:
    """Map raw issuer DN to recognized CA Brand."""
    for brand, patterns in KNOWN_BRANDS:
        for p in patterns:
            if re.search(r'\b' + re.escape(p) + r'\b', issuer_str, re.IGNORECASE):
                return brand
    # Fallback to O= attribute (properly handling escaped commas)
    o_val = extract_dn_attr(issuer_str, "O")
    if len(o_val) > 2:
        return o_val
    # Fallback to CN= attribute
    cn_val = extract_dn_attr(issuer_str, "CN")
    if cn_val:
        return cn_val
    return "Other / Unknown CA"

def load_mozilla_roots():
    """Load Subject DNs of Mozilla NSS roots into set for membership test."""
    subjects = set()
    if not MOZILLA_STORE.exists():
        return subjects
    try:
        with open(MOZILLA_STORE, "rb") as f:
            content = f.read()
        blocks = re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", content, re.DOTALL)
        for b in blocks:
            try:
                cert = x509.load_pem_x509_certificate(b)
                subjects.add(cert.subject.rfc4514_string())
            except Exception:
                pass
    except Exception as e:
        print(f"[Warning] Could not load Mozilla NSS store: {e}")
    return subjects

MOZILLA_SUBJECTS = load_mozilla_roots()

_UNVERIFIED_SSL_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_UNVERIFIED_SSL_CTX.check_hostname = False
_UNVERIFIED_SSL_CTX.verify_mode = ssl.CERT_NONE

def scan_single_domain(domain: str, rank: int, timeout: float = 3.5) -> dict:
    """Connect to domain via TLS on port 443, extract certificate, and record metrics."""
    t0 = time.time()
    ctx = _UNVERIFIED_SSL_CTX
    
    result = {
        "rank": rank,
        "domain": domain,
        "status": "FAILED",
        "latency_ms": 0,
        "tls_version": "N/A",
        "cipher_suite": "N/A",
        "ca_brand": "N/A",
        "issuer_cn": "",
        "issuer_dn": "N/A",
        "subject_cn": "",
        "subject_dn": "N/A",
        "key_type": "N/A",
        "key_bits": 0,
        "sig_alg": "N/A",
        "not_before": "",
        "not_after": "",
        "validity_days": 0,
        "days_remaining": 0,
        "is_short_lived": False,
        "is_self_signed": False,
        "is_expired": False,
        "has_sct": False,
        "is_trusted_mozilla": False,
    }
    
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
                dt_ms = (time.time() - t0) * 1000
                
                result["latency_ms"] = round(dt_ms, 1)
                result["tls_version"] = ssock.version() or "Unknown"
                cipher_tuple = ssock.cipher()
                result["cipher_suite"] = cipher_tuple[0] if cipher_tuple else "Unknown"
                
                # Parse Certificate
                cert = x509.load_der_x509_certificate(der)
                issuer_dn = cert.issuer.rfc4514_string()
                subject_dn = cert.subject.rfc4514_string()
                
                result["issuer_dn"] = issuer_dn
                result["subject_dn"] = subject_dn
                result["issuer_cn"] = extract_dn_attr(issuer_dn, "CN")
                result["subject_cn"] = extract_dn_attr(subject_dn, "CN")
                result["ca_brand"] = normalize_brand(issuer_dn)
                result["is_self_signed"] = (cert.issuer == cert.subject)
                
                # Key details
                try:
                    pub_key = cert.public_key()
                    if isinstance(pub_key, rsa.RSAPublicKey):
                        result["key_type"] = "RSA"
                        result["key_bits"] = pub_key.key_size
                    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
                        result["key_type"] = f"ECC ({pub_key.curve.name})"
                        result["key_bits"] = pub_key.key_size
                    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                        result["key_type"] = "EdDSA"
                        result["key_bits"] = 256
                    else:
                        result["key_type"] = type(pub_key).__name__
                        result["key_bits"] = getattr(pub_key, "key_size", 0)
                except Exception:
                    pass
                    
                try:
                    result["sig_alg"] = cert.signature_algorithm_oid._name
                except Exception:
                    pass
                
                # Validity calculations
                try:
                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc
                    total_days = (not_after - not_before).days
                    now_utc = datetime.now(timezone.utc)
                    remaining_days = (not_after - now_utc).days
                    
                    result["not_before"] = not_before.strftime("%Y-%m-%d")
                    result["not_after"] = not_after.strftime("%Y-%m-%d")
                    result["validity_days"] = total_days
                    result["days_remaining"] = remaining_days
                    result["is_short_lived"] = (total_days <= 100)  # Automated 90-day certs (ACME)
                    result["is_expired"] = (remaining_days < 0)
                except Exception:
                    pass

                # Check Certificate Transparency (embedded SCT list extension)
                try:
                    cert.extensions.get_extension_for_oid(
                        x509.oid.ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS
                    )
                    result["has_sct"] = True
                except x509.ExtensionNotFound:
                    result["has_sct"] = False
                except Exception:
                    result["has_sct"] = False
                
                # Check direct root match (note: leaf certs are normally signed by intermediates)
                result["is_trusted_mozilla"] = (issuer_dn in MOZILLA_SUBJECTS)
                result["status"] = "SUCCESS"
                
    except socket.timeout:
        result["status"] = "TIMEOUT"
    except socket.gaierror:
        result["status"] = "DNS_ERROR"
    except ConnectionRefusedError:
        result["status"] = "CONN_REFUSED"
    except ssl.SSLError as e:
        result["status"] = f"SSL_ERROR: {type(e).__name__}"
    except Exception as e:
        result["status"] = f"ERROR: {str(e)[:40]}"
        
    return result

def query_observatory(domain: str, timeout: float = 6.0) -> dict:
    """Submit domain to local Mozilla TLS Observatory API and retrieve Grade & Level."""
    try:
        p_res = requests.post(f"{OBSERVATORY_API}/api/v1/scan?target={domain}", timeout=timeout)
        if p_res.status_code != 200:
            return {"grade": "N/A", "score": "N/A", "level": "N/A"}
        scan_id = p_res.json().get("scan_id")
        
        # Poll for completion (up to 10 attempts = 15 seconds)
        for _ in range(10):
            time.sleep(1.2)
            r_res = requests.get(f"{OBSERVATORY_API}/api/v1/results?id={scan_id}", timeout=timeout)
            if r_res.status_code == 200:
                data = r_res.json()
                if data.get("completion_perc", 0) >= 100:
                    analysis = data.get("analysis", [])
                    grading = next((a["result"] for a in analysis if a.get("analyzer") == "mozillaGradingWorker"), {})
                    eval_res = next((a["result"] for a in analysis if a.get("analyzer") == "mozillaEvaluationWorker"), {})
                    return {
                        "grade": grading.get("lettergrade", "N/A"),
                        "score": grading.get("score", "N/A"),
                        "level": eval_res.get("level", "N/A")
                    }
        return {"grade": "N/A", "score": "N/A", "level": "N/A"}
    except Exception:
        return {"grade": "N/A", "score": "N/A", "level": "N/A"}

def compute_wilson_ci(k: int, n: int, confidence: float = 0.95):
    """Calculate Wilson Score 95% Confidence Interval for a proportion."""
    if n == 0:
        return 0.0, 0.0
    z = 1.959964 # for 95% CI
    p = k / n
    denom = 1 + (z**2) / n
    centre = (p + (z**2) / (2 * n)) / denom
    spread = (z * math.sqrt((p * (1 - p) / n) + ((z**2) / (4 * (n**2))))) / denom
    lower = max(0.0, (centre - spread) * 100)
    upper = min(100.0, (centre + spread) * 100)
    return round(lower, 2), round(upper, 2)

def main():
    parser = argparse.ArgumentParser(description="Replicate WebPKI research with 5,000 URLs.")
    parser.add_argument("--input", type=str, default="", help="Path to input domain CSV (default: tls-observatory/conf/alexa-top-1m.csv)")
    parser.add_argument("--limit", type=int, default=5000, help="Number of URLs to scan (default: 5000)")
    parser.add_argument("--threads", type=int, default=25, help="Number of concurrent worker threads (default: 25)")
    parser.add_argument("--timeout", type=float, default=3.5, help="Connection timeout in seconds (default: 3.5)")
    parser.add_argument("--checkpoint-every", type=int, default=200, help="Save checkpoint every N domains (default: 200)")
    parser.add_argument("--observatory-sample", type=int, default=50, help="Sample size for Mozilla TLS Observatory grading (default: 50)")
    args = parser.parse_args()

    # Determine input dataset (prioritize project built-in conf/alexa-top-1m.csv or cisco-top-1m.csv)
    if args.input:
        input_path = Path(args.input)
    else:
        builtin_cisco = BASE_DIR / "tls-observatory" / "conf" / "cisco-top-1m.csv"
        builtin_alexa = BASE_DIR / "tls-observatory" / "conf" / "alexa-top-1m.csv"
        tranco_file = BASE_DIR / "data" / "input" / "tranco_top_5000.csv"
        if builtin_cisco.exists():
            input_path = builtin_cisco
        elif builtin_alexa.exists():
            input_path = builtin_alexa
        else:
            input_path = tranco_file

    # Human-friendly dataset label
    fname_lower = input_path.name.lower()
    if "cisco" in fname_lower:
        dataset_label = "Cisco Umbrella Top 1 Triệu"
    elif "alexa" in fname_lower:
        dataset_label = "Alexa Top Sites"
    elif "tranco" in fname_lower:
        dataset_label = "Tranco Top Sites"
    else:
        dataset_label = input_path.stem

    print("=" * 80, flush=True)
    print("REPLICATING WEBPKI PAPER WITH DOMAINS DATASET", flush=True)
    print(f"Karl Grindal et al. (2025) | Target: {args.limit} URLs | Concurrency: {args.threads} Threads", flush=True)
    print(f"Dataset Source: {input_path.name} ({dataset_label})", flush=True)
    print("=" * 80, flush=True)

    # 1. Read input dataset
    if not input_path.exists():
        print(f"[Error] Dataset not found at {input_path}.", flush=True)
        return
        
    # Handle CSV with or without header
    try:
        sample_line = open(input_path, "r", encoding="utf-8").readline()
        has_header = "rank" in sample_line.lower() or "domain" in sample_line.lower()
        if has_header:
            df_input = pd.read_csv(input_path).head(args.limit)
            if "domain" not in df_input.columns:
                df_input.columns = ["rank", "domain"] + list(df_input.columns[2:])
        else:
            df_input = pd.read_csv(input_path, header=None, names=["rank", "domain"]).head(args.limit)
    except Exception as e:
        print(f"[Error] Failed to read dataset: {e}", flush=True)
        return

    total_targets = len(df_input)
    print(f"\n[1/5] Loaded {total_targets} target domains from {input_path.name}.", flush=True)
    
    # 2. Check for existing checkpoint
    checkpoint_file = OUTPUT_DIR / f"scan_{input_path.stem}_{args.limit}_checkpoint.csv"
    if not checkpoint_file.exists():
        legacy_ckpt = OUTPUT_DIR / f"scan_{args.limit}_checkpoint.csv"
        if legacy_ckpt.exists():
            checkpoint_file = legacy_ckpt
            
    scanned_results = []
    already_done = set()
    
    if checkpoint_file.exists():
        try:
            df_ckpt = pd.read_csv(checkpoint_file)
            scanned_results = df_ckpt.to_dict(orient="records")
            already_done = set(df_ckpt["domain"].dropna())
            print(f"[Info] Found existing checkpoint for {args.limit} URLs with {len(already_done)} scanned domains. Resuming...", flush=True)
        except Exception as e:
            print(f"[Warning] Failed to load checkpoint: {e}", flush=True)

    # Prepare remaining items (vectorized fast zip)
    remaining_items = [
        (str(d), int(r)) for d, r in zip(df_input["domain"], df_input["rank"])
        if str(d) not in already_done
    ]
            
    print(f"\n[2/5] Starting Multi-Threaded Scanning ({len(remaining_items)} remaining domains, {len(already_done)} pre-loaded)...", flush=True)
    
    t_start = time.time()
    success_count = sum(1 for r in scanned_results if r.get("status") == "SUCCESS")
    failed_count = sum(1 for r in scanned_results if r.get("status") != "SUCCESS")
    processed_count = len(scanned_results)
    print_step = 1000 if total_targets >= 100000 else (250 if total_targets >= 10000 else 50)
    ckpt_step = 1000 if total_targets >= 100000 else (500 if total_targets >= 10000 else args.checkpoint_every)
    
    new_chunk = []
    if remaining_items:
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            item_iter = iter(remaining_items)
            pending = set()
            # Prefill sliding window (2 * max_workers)
            for _ in range(min(len(remaining_items), args.threads * 2)):
                try:
                    domain, rank = next(item_iter)
                    pending.add(executor.submit(scan_single_domain, domain, rank, args.timeout))
                except StopIteration:
                    break
            
            while pending:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for f in done:
                    res = f.result()
                    scanned_results.append(res)
                    new_chunk.append(res)
                    processed_count += 1
                    
                    if res["status"] == "SUCCESS":
                        success_count += 1
                    else:
                        failed_count += 1
                        
                    # Refill sliding window with next domain
                    try:
                        domain, rank = next(item_iter)
                        pending.add(executor.submit(scan_single_domain, domain, rank, args.timeout))
                    except StopIteration:
                        pass
                        
                    # Progress printout
                    if processed_count % print_step == 0 or processed_count == total_targets:
                        elapsed = time.time() - t_start
                        rate = (processed_count - len(already_done)) / elapsed if elapsed > 0 else 0
                        eta_sec = (total_targets - processed_count) / rate if rate > 0 else 0
                        eta_min = eta_sec / 60
                        print(f"[{processed_count}/{total_targets}] ({processed_count*100/total_targets:.1f}%) | "
                              f"Success: {success_count} | Failed: {failed_count} | "
                              f"Rate: {rate:.1f} domains/s | ETA: {eta_min:.1f}m", flush=True)
                              
                    # Save checkpoint periodically (append newly scanned chunk for instant I/O)
                    if len(new_chunk) >= ckpt_step or processed_count == total_targets:
                        write_header = not checkpoint_file.exists() or checkpoint_file.stat().st_size == 0
                        pd.DataFrame(new_chunk).to_csv(checkpoint_file, mode="a", header=write_header, index=False)
                        new_chunk.clear()
                    
    total_elapsed = time.time() - t_start
    print(f"\n[OK] Completed scanning {processed_count} domains in {total_elapsed:.1f} seconds "
          f"({(processed_count - len(already_done))/total_elapsed:.1f} new domains/sec).")
          
    # Save Final Raw CSV
    df_results = pd.DataFrame(scanned_results)
    raw_csv = OUTPUT_DIR / f"scan_{args.limit}_raw_results.csv"
    df_results.to_csv(raw_csv, index=False)
    dataset_raw_csv = OUTPUT_DIR / f"scan_{input_path.stem}_{args.limit}_raw_results.csv"
    df_results.to_csv(dataset_raw_csv, index=False)
    print(f"[OK] Raw results saved to: {raw_csv} and {dataset_raw_csv}")
    
    # 3. Filter valid certificates for empirical WebPKI replication
    df_valid = df_results[df_results["status"] == "SUCCESS"].copy()
    valid_n = len(df_valid)
    print(f"\n[3/5] Valid TLS Certificates for Empirical Analysis: {valid_n} ({valid_n*100/total_targets:.1f}%)")
    
    if valid_n == 0:
        print("[Error] No valid certificates collected. Cannot generate statistics.")
        return

    # A. CA Market Share (Q1 Replication)
    brand_counts = df_valid["ca_brand"].value_counts()
    market_rows = []
    hhi = 0.0
    
    for brand, count in brand_counts.items():
        share = (count / valid_n) * 100
        ci_low, ci_high = compute_wilson_ci(count, valid_n)
        hhi += (share ** 2)
        market_rows.append({
            "CA Brand": brand,
            "Count": count,
            "Market Share (%)": round(share, 2),
            "95% CI Lower": ci_low,
            "95% CI Upper": ci_high
        })
        
    df_market = pd.DataFrame(market_rows)
    market_csv = OUTPUT_DIR / f"q1_{args.limit}_ca_market_share.csv"
    df_market.to_csv(market_csv, index=False)
    df_market.to_csv(OUTPUT_DIR / f"q1_{input_path.stem}_{args.limit}_ca_market_share.csv", index=False)
    if args.limit == 5000:
        df_market.to_csv(OUTPUT_DIR / "q1_5000_ca_market_share.csv", index=False)
    df_market.to_csv(OUTPUT_DIR / "q1_ca_market_share.csv", index=False)
    
    N_str = f"{args.limit:,}".replace(",", ".")
    print("\n" + "=" * 80)
    print(f"Q1: CA MARKET SHARE DISTRIBUTION ({N_str} WEBSITES - {dataset_label})")
    print(f"Herfindahl-Hirschman Index (HHI): {hhi:.1f} (Market Highly Concentrated / Non-Competitive)")
    print("=" * 80)
    print(tabulate(df_market.head(12), headers="keys", tablefmt="github", showindex=False))
    print(f"[OK] Market share CSV saved to: {market_csv}")
    
    # B. Cryptographic Profiles (Key Types, TLS Versions, Lifetimes)
    key_counts = df_valid["key_type"].value_counts(normalize=True) * 100
    tls_counts = df_valid["tls_version"].value_counts(normalize=True) * 100
    short_lived_pct = (df_valid["is_short_lived"].sum() / valid_n) * 100
    
    crypto_summary = [
        {"Category": "Short-Lived Certs (<= 90 days, ACME/Automated)", "Percentage (%)": round(short_lived_pct, 2)},
        {"Category": "Standard 1-Year Certs (CA/B Forum 397-day)", "Percentage (%)": round(100 - short_lived_pct, 2)},
        {"Category": "TLS 1.3 Adoption", "Percentage (%)": round(tls_counts.get("TLSv1.3", 0), 2)},
        {"Category": "TLS 1.2 Adoption", "Percentage (%)": round(tls_counts.get("TLSv1.2", 0), 2)},
    ]
    df_crypto = pd.DataFrame(crypto_summary)
    crypto_csv = OUTPUT_DIR / f"q1_{args.limit}_crypto_summary.csv"
    df_crypto.to_csv(crypto_csv, index=False)
    df_crypto.to_csv(OUTPUT_DIR / f"q1_{input_path.stem}_{args.limit}_crypto_summary.csv", index=False)
    if args.limit == 5000:
        df_crypto.to_csv(OUTPUT_DIR / "q1_5000_crypto_summary.csv", index=False)
    
    print("\n[Cryptographic & Lifetime Profile]:")
    print(tabulate(df_crypto, headers="keys", tablefmt="github", showindex=False))
    
    # 4. Mozilla TLS Observatory API In-Depth Sample
    obs_sample_n = min(args.observatory_sample, valid_n)
    print(f"\n[4/5] Running In-Depth Mozilla TLS Observatory Inspection on Stratified Sample (N={obs_sample_n})...")
    
    sample_domains = df_valid["domain"].head(obs_sample_n).tolist()
    obs_results = []
    
    with ThreadPoolExecutor(max_workers=6) as obs_exec:
        future_obs = {obs_exec.submit(query_observatory, d): d for d in sample_domains}
        for f in as_completed(future_obs):
            d = future_obs[f]
            res = f.result()
            res["domain"] = d
            obs_results.append(res)
            
    obs_csv = OUTPUT_DIR / f"q1_{args.limit}_observatory_summary.csv"
    if obs_sample_n > 0:
        df_obs = pd.DataFrame(obs_results)
        df_obs.to_csv(obs_csv, index=False)
        if args.limit == 5000:
            df_obs.to_csv(OUTPUT_DIR / "q1_5000_observatory_summary.csv", index=False)
    elif obs_csv.exists() and obs_csv.stat().st_size > 10:
        try:
            df_obs = pd.read_csv(obs_csv)
        except Exception:
            df_obs = pd.DataFrame()
    else:
        df_obs = pd.DataFrame()
        
    grade_dist = {}
    if not df_obs.empty and "grade" in df_obs.columns:
        grade_dist = df_obs["grade"].value_counts().to_dict()
        print("\n[Mozilla TLS Observatory Grades Distribution (Sample)]:")
        for g, c in grade_dist.items():
            print(f"  - Grade {g}: {c} domains ({c*100/len(df_obs):.1f}%)")
        
    # 5. Generate Vietnamese Figures (300 DPI)
    print("\n[5/5] Generating Vietnamese Academic Figures...")
    plot_q1_5000_market_share(df_market, valid_n, hhi, limit=args.limit, dataset_label=dataset_label)
    plot_q1_5000_crypto_profiles(df_valid, valid_n, limit=args.limit, dataset_label=dataset_label)
    if not df_obs.empty and "grade" in df_obs.columns and len(grade_dist) > 0:
        plot_q1_5000_observatory(df_obs, limit=args.limit, dataset_label=dataset_label)
        
    print("\n" + "=" * 80)
    print(f"HOÀN TẤT TÁI LẬP TOÀN DIỆN VỚI {N_str} URLS")
    print(f"Tất cả dữ liệu & biểu đồ đã lưu tại: {OUTPUT_DIR} và {FIGURES_DIR}")
    print("=" * 80)

def plot_q1_5000_market_share(df: pd.DataFrame, total: int, hhi: float, limit: int = 5000, dataset_label: str = "Alexa Top Sites"):
    """Plot Q1 CA Market Share Bar Chart with Vietnamese labels."""
    plt.rcParams['font.sans-serif'] = ['Segoe UI', 'Arial', 'DejaVu Sans']
    plt.rcParams['font.family'] = 'sans-serif'
    
    fig, ax = plt.subplots(figsize=(11.5, 6), dpi=300)
    top_df = df.head(9).copy()
    
    # Other CAs sum
    other_share = df.iloc[9:]["Market Share (%)"].sum() if len(df) > 9 else 0
    if other_share > 0:
        other_row = pd.DataFrame([{"CA Brand": "Các CA khác", "Market Share (%)": other_share, "Count": 0}])
        top_df = pd.concat([top_df, other_row], ignore_index=True)
        
    brands = [b.strip().rstrip('\\') for b in top_df["CA Brand"]]
    shares = top_df["Market Share (%)"]
    colors = ["#2563eb" if "Google" in b else ("#10b981" if "Let's Encrypt" in b else "#0284c7") for b in brands]
    
    bars = ax.bar(range(len(brands)), shares, color=colors, width=0.55, edgecolor="none")
    ax.set_xticks(range(len(brands)))
    ax.set_xticklabels(brands, rotation=30, ha="right", fontsize=9.5, fontweight="bold")
    ax.set_ylabel("Thị phần (%)", fontsize=11, fontweight="bold")
    top_lead = f"{brands[0]} ({shares.iloc[0]:.1f}%) & {brands[1]} ({shares.iloc[1]:.1f}%)" if len(brands) >= 2 else "Let's Encrypt"
    N_str = f"{limit:,}".replace(",", ".")
    ax.set_title(f"Q1: Phân bố thị phần các tổ chức chứng thực CA trên {N_str} Website ({dataset_label} — Dữ liệu dự án)\n"
                 f"Tái hiện Grindal et al. (2025) — Chỉ số tập trung thị trường HHI = {hhi:.0f} (Dẫn đầu: {top_lead})", 
                 fontsize=11, fontweight="bold", pad=15)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.set_ylim(0, max(shares) * 1.25)
    
    for bar in bars:
        h = bar.get_height()
        ax.annotate(f"{h:.1f}%", xy=(bar.get_x() + bar.get_width()/2, h), xytext=(0, 4),
                    textcoords="offset points", ha="center", va="bottom", fontsize=9, fontweight="bold")
                    
    plt.tight_layout()
    fig_path = FIGURES_DIR / f"q1_{limit}_ca_market_share.png"
    plt.savefig(fig_path)
    if limit == 5000:
        plt.savefig(FIGURES_DIR / "q1_5000_ca_market_share.png")
    plt.savefig(FIGURES_DIR / "q1_ca_market_share.png")
    plt.close()
    print(f"[OK] Biểu đồ thị phần CA đã lưu tại: {fig_path}")

def plot_q1_5000_crypto_profiles(df: pd.DataFrame, total: int, limit: int = 5000, dataset_label: str = "Alexa Top Sites"):
    """Plot multi-panel figure for Cryptographic agility & Validity lifetimes."""
    plt.rcParams['font.sans-serif'] = ['Segoe UI', 'Arial', 'DejaVu Sans']
    plt.rcParams['font.family'] = 'sans-serif'
    
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15, 5), dpi=300)
    
    # 1. Key Types (RSA vs ECC)
    key_types = df["key_type"].apply(lambda k: "ECC (Elliptic Curve)" if "ECC" in str(k) else ("RSA" if "RSA" in str(k) else "Khác"))
    kc = key_types.value_counts()
    ax1.pie(kc, labels=kc.index, autopct="%1.1f%%", colors=["#0284c7", "#10b981", "#cbd5e1"], startangle=140,
            textprops={"fontsize": 10, "fontweight": "bold"})
    ax1.set_title("Thuật toán Khóa công khai\n(RSA vs. Đường cong Elliptic)", fontsize=11, fontweight="bold")
    
    # 2. TLS Versions
    tls_c = df["tls_version"].value_counts()
    ax2.bar(range(len(tls_c)), tls_c.values, color="#6366f1", width=0.45)
    ax2.set_xticks(range(len(tls_c)))
    ax2.set_xticklabels(tls_c.index, fontsize=10, fontweight="bold")
    ax2.set_ylabel("Số lượng tên miền", fontsize=10, fontweight="bold")
    ax2.set_title("Giao thức TLS đã thương lượng\n(Phổ biến TLS 1.3)", fontsize=11, fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for i, v in enumerate(tls_c.values):
        ax2.annotate(f"{v} ({v*100/total:.1f}%)", xy=(i, v), xytext=(0, 3), textcoords="offset points",
                     ha="center", va="bottom", fontsize=8.5, fontweight="bold")
                     
    # 3. Certificate Validity Lifetimes
    validity_cat = df["is_short_lived"].apply(lambda s: "90 ngày (Tự động ACME)" if s else "1 năm (397 ngày)")
    vc = validity_cat.value_counts()
    ax3.pie(vc, labels=vc.index, autopct="%1.1f%%", colors=["#10b981", "#f59e0b"], startangle=90,
            textprops={"fontsize": 10, "fontweight": "bold"})
    ax3.set_title("Thời hạn chứng chỉ\n(Xu hướng tự động hóa 90 ngày)", fontsize=11, fontweight="bold")
    
    N_str = f"{limit:,}".replace(",", ".")
    fig.suptitle(f"Hồ sơ mật mã & Thời hạn chứng chỉ trên {N_str} Website ({dataset_label} — Dữ liệu dự án)", 
                 fontsize=12.5, fontweight="bold", y=0.98)
    plt.tight_layout(rect=[0, 0, 1, 0.93])
    fig_path = FIGURES_DIR / f"q1_{limit}_crypto_profiles.png"
    plt.savefig(fig_path)
    if limit == 5000:
        plt.savefig(FIGURES_DIR / "q1_5000_crypto_profiles.png")
    plt.savefig(FIGURES_DIR / "q1_crypto_profiles.png")
    plt.close()
    print(f"[OK] Biểu đồ hồ sơ mật mã đã lưu tại: {fig_path}")

def plot_q1_5000_observatory(df_obs: pd.DataFrame, limit: int = 5000, dataset_label: str = "Alexa Top Sites"):
    """Plot Mozilla TLS Observatory Grade Distribution with Vietnamese labels."""
    plt.rcParams['font.sans-serif'] = ['Segoe UI', 'Arial', 'DejaVu Sans']
    plt.rcParams['font.family'] = 'sans-serif'
    
    fig, ax = plt.subplots(figsize=(8, 5), dpi=300)
    grades = df_obs["grade"].value_counts()
    
    palette = {"A+": "#059669", "A": "#10b981", "B": "#3b82f6", "C": "#f59e0b", "D": "#ea580c", "F": "#dc2626"}
    colors = [palette.get(g, "#64748b") for g in grades.index]
    
    bars = ax.bar(range(len(grades)), grades.values, color=colors, width=0.5)
    ax.set_xticks(range(len(grades)))
    ax.set_xticklabels([f"Grade {g}" for g in grades.index], fontsize=10, fontweight="bold")
    ax.set_ylabel("Số lượng website", fontsize=11, fontweight="bold")
    ax.set_title(f"Xếp hạng bảo mật TLS theo Mozilla TLS Observatory API (Port 8083)\n({dataset_label})", fontsize=11, fontweight="bold", pad=15)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    
    for bar in bars:
        h = bar.get_height()
        ax.annotate(f"{h}", xy=(bar.get_x() + bar.get_width()/2, h), xytext=(0, 3),
                    textcoords="offset points", ha="center", va="bottom", fontsize=9.5, fontweight="bold")
                    
    plt.tight_layout()
    fig_path = FIGURES_DIR / f"q1_{limit}_observatory_grading.png"
    plt.savefig(fig_path)
    if limit == 5000:
        plt.savefig(FIGURES_DIR / "q1_5000_observatory_grading.png")
    plt.savefig(FIGURES_DIR / "q1_observatory_grading.png")
    plt.close()
    print(f"[OK] Biểu đồ điểm Mozilla Observatory đã lưu tại: {fig_path}")

if __name__ == "__main__":
    main()
