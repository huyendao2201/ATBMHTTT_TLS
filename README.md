# Máy quét cấu hình TLS và chấm điểm rủi ro
## Thông tin đồ án

| Nội dung | Chi tiết |
| :--- | :--- |
| **Tên đề tài** | Máy quét cấu hình TLS và chấm điểm rủi ro |
| **Môn học** | An toàn và Bảo mật Hệ thống Thông tin |
| **Khoa** | Khoa Công nghệ Thông tin|
| **Giảng viên hướng dẫn** | ThS. Phạm Trọng Huynh |
| **Sinh viên thực hiện** | Đào Thị Thu Huyền |
| **Mã số sinh viên / Lớp** | `1150080097` - Lớp `11CNPM2` |
| **Khóa** | `2022 - 2026` |

---
## Cấu trúc thư mục trên GitHub

Toàn bộ mã nguồn, tệp cấu hình, hình ảnh biểu đồ, bảng biểu kết quả và tài liệu minh họa được sắp xếp theo từng thư mục rõ ràng để tiện kiểm tra và đối chiếu với báo cáo Word:

```text
ATTT_TLS/
├── README.md                       # Giới thiệu dự án và hướng dẫn cài đặt, chạy thử
├── requirements.txt                # Danh sách các thư viện Python cần cài đặt
├── .gitignore                      # Cấu hình loại trừ thư mục môi trường ảo và file tạm quá nặng
├── src/                            # Toàn bộ mã nguồn chương trình Python
│   ├── lay_mau_common_crawl.py         # Bước 1: Rút 4 bộ mẫu đường link thế giới không trùng nhau
│   ├── lay_mau_common_crawl_vn.py      # Bước 1: Rút ngẫu nhiên đều 1 triệu đường link Việt Nam (.vn)
│   ├── thu_vien_quet_tls.py            # Bước 2-3: Các hàm kết nối kiểm tra chứng nhận và gom tên hãng
│   ├── quet_tls.py                     # Bước 2-3: Quét nhiều luồng theo tên miền và chấm chỉ số an toàn
│   ├── tai_trang_lay_cert.py           # Bước 2-3: Mở từng trang thật (tối đa 10 giây) để kiểm tra chéo
├── figures/                        # 13 hình ảnh, sơ đồ và biểu đồ đang dùng trong báo cáo Word
│   ├── hinh_01_chuoi_chung_chi.png
│   ├── hinh_02_tang_truong_lets_encrypt.png
│   ├── hinh_03_phan_bo_do_dai_du_lieu.png
│   ├── hinh_04_quy_trinh_4_buoc.png
│   ├── hinh_05_so_ca_6_kho_goc.png
│   ├── hinh_06_phan_bo_khu_vuc_ca.png
│   ├── hinh_07_so_sanh_thi_phan_cac_luot.png
│   ├── hinh_08_so_sanh_tai_lap_va_bai_bao.png
│   ├── hinh_09a_trinh_duyet_desktop_bai_bao.png
│   ├── hinh_09b_trinh_duyet_desktop_tai_lap.png
│   ├── hinh_10a_trinh_duyet_mobile_bai_bao.png
│   ├── hinh_10b_trinh_duyet_mobile_tai_lap.png
│   └── hinh_11_thi_phan_ca_viet_nam.png
├── data/                           # Dữ liệu mẫu đầu vào và các bảng biểu kết quả tổng hợp
│   ├── input/                          # Tệp danh sách đường link mẫu (.tsv, .json)
│   └── output/                         # Các bảng số liệu thống kê (.csv, .json)
├── tls-observatory/                # Mã nguồn và cấu hình công cụ Mozilla TLS Observatory (Docker)
├── tyaf018.pdf                     # Bài báo khoa học gốc tiếng Anh (Grindal et al., 2025)
└── tyaf018_vi.pdf                  # Bản dịch tiếng Việt tham khảo của bài báo gốc
```

---

## Bảng đối chiếu hình ảnh và bảng biểu với Báo cáo Word


| Hình / Bảng trong Báo cáo Word | Tệp tài nguyên tương ứng trên GitHub |
| :--- | :--- |
| **Hình 1** - Chuỗi chứng chỉ trong hệ thống WebPKI và cách trình duyệt kiểm tra | `figures/hinh_01_chuoi_chung_chi.png` |
| **Hình 2** - Tăng trưởng chứng chỉ miễn phí Let's Encrypt (2016–2024) | `figures/hinh_02_tang_truong_lets_encrypt.png` |
| **Bảng 1** - Tổng hợp các cơ sở dữ liệu và công cụ công khai | `README.md` / `data/input/` |
| **Bảng 2** - Mối liên hệ giữa mục tiêu, nguồn dữ liệu và chỉ số đánh giá | `FileChinh_45Trang.docx` (Chương 2) |
| **Bảng 3** - Mô tả năm bộ dữ liệu 5.000.000 đường dẫn từ Common Crawl | `data/input/` |
| **Hình 3** - Phân bố độ dài đường dẫn (a) và tên miền (b) | `figures/hinh_03_phan_bo_do_dai_du_lieu.png` |
| **Hình 4** - Sơ đồ quy trình hoạt động 4 bước của mô hình | `figures/hinh_04_quy_trinh_4_buoc.png` |
| **Bảng 4** - Cấu trúc và chức năng 6 module Python trong `src/` | `src/` |
| **Bảng 5** - Bảy tiêu chí đánh giá an toàn và rủi ro cấu hình website | `src/thu_vien_quet_tls.py` & `src/quet_tls.py` |
| **Bảng 6 & Hình 5** - Số chứng chỉ gốc và CA trong 6 kho tin cậy | `figures/hinh_05_so_ca_6_kho_goc.png` & `data/output/fig5_ca_count_root_stores.csv` |
| **Bảng 7 & Hình 6** - Phân bố khu vực thành viên CA/B Forum | `figures/hinh_06_phan_bo_khu_vuc_ca.png` & `data/output/fig6_7_cabf_members_by_region.csv` |
| **Bảng 8** - Thị phần CA trên năm bộ mẫu (5.000.000 đường dẫn) | `data/output/tong_hop_5_so_do_P2.csv` |
| **Hình 7 & Hình 8** - So sánh thị phần giữa các bộ mẫu và bài báo 2023 | `figures/hinh_07_so_sanh_thi_phan_cac_luot.png`, `figures/hinh_08_so_sanh_tai_lap_va_bai_bao.png` |
| **Bảng 9** - Trung bình 4 bộ mẫu toàn cầu và so sánh với `.vn` theo tên miền | `data/output/tong_hop_5_so_do_D.csv` |
| **Hình 9** - So sánh thị phần trình duyệt máy tính (bài báo vs. StatCounter 2024) | `figures/hinh_09a_trinh_duyet_desktop_bai_bao.png`, `figures/hinh_09b_trinh_duyet_desktop_tai_lap.png` |
| **Hình 10** - So sánh thị phần trình duyệt di động (bài báo vs. StatCounter 2024) | `figures/hinh_10a_trinh_duyet_mobile_bai_bao.png`, `figures/hinh_10b_trinh_duyet_mobile_tai_lap.png` |
| **Bảng 10** - Thị phần trình duyệt máy tính và di động (StatCounter 2024) | `FileChinh_45Trang.docx` (mục 4.4) |
| **Hình 11** - Thị phần các tổ chức cấp chứng chỉ tại Việt Nam (`.vn`) | `figures/hinh_11_thi_phan_ca_viet_nam.png` |
| **Dữ liệu mở rộng `.vn` trong `data/output/`** | `vn_phan_tang_ten_mien.csv`, `tong_hop_chi_so_mo_rong.csv`, `vn_other_cas_top30.csv`, `pageload_so_sanh_phuong_phap.csv` |

---

## Hướng dẫn cài đặt và chạy chương trình

### Yêu cầu chuẩn bị

- Máy tính cài sẵn **Python** 
- Có kết nối mạng Internet nếu muốn chạy quét kiểm tra trang web trực tiếp.

### Bước 1: Tải mã nguồn về máy từ repogithub

```powershell
git clone <duong-dan-repository-github>
cd ATBMHTTT_TLS
```

### Bước 2: Tạo môi trường Python riêng và cài thư viện từ `requirements.txt`

Mở cửa sổ **PowerShell** tại thư mục dự án và chạy:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Bước 3: Các lệnh chạy kiểm tra chương trình

Có thể chạy ở **chế độ thử nghiệm nhỏ (500 - 1.000 trang)** để kiểm tra kết quả ngay chỉ sau 1 - 2 phút:

1. **Quét kiểm tra thử 500 trang web từ bộ mẫu có sẵn:**

   ```powershell
   .\.venv\Scripts\python.exe src\quet_tls.py --input data\input\common_crawl_100k_v2.tsv --max-hosts 500 --tag thu_nghiem
   ```

   Kết quả xuất ra tại thư mục `data/output/` dưới dạng tệp `.csv` mở được trực tiếp bằng Excel (`<tag>_quet_host.csv`, `<tag>_tong_hop.csv`).

   Lệnh chạy quét đầy đủ 1 bộ mẫu 1.000.000 đường link 

   ```powershell
   # Bộ mẫu toàn cầu (Mẫu 1)
   .\.venv\Scripts\python.exe src\quet_tls.py --input data\input\common_crawl_1m_v2.tsv --threads 220 --timeout 10 --tag fig2_cc1m

   # Bộ mẫu Việt Nam (.vn)
   .\.venv\Scripts\python.exe src\quet_tls.py --input data\input\common_crawl_vn_1m.tsv --threads 220 --timeout 10 --tag fig2_vn1m
   ```

2. **Chạy thử chế độ mở trang thực tế chờ tối đa 10 giây (1.000 đường link):**

   ```powershell
   .\.venv\Scripts\python.exe src\tai_trang_lay_cert.py --input data\input\common_crawl_100k_v2.tsv --tag thu_nghiem_1k --limit 1000
   ```

   *Nếu muốn chạy đầy đủ toàn bộ file dữ liệu (bỏ `--limit`, giữ giới hạn 2 kết nối/host và chờ tối đa 10 giây/URL):*

   ```powershell
   .\.venv\Scripts\python.exe src\tai_trang_lay_cert.py --input data\input\common_crawl_vn_1m.tsv --tag vn1m --concurrency 200 --max-per-host 2 --timeout 10
   ```

   *Kết quả lưu tại `data/output/pageload_<tag>.csv` và file tóm tắt `data/output/pageload_<tag>_tong_hop.json`.*

3. **Rút mẫu danh sách đường link mới từ Common Crawl :**

   ```powershell
   # Rút thử 10.000 đường link toàn cầu
   .\.venv\Scripts\python.exe src\lay_mau_common_crawl.py --target 10000 --blocks 200 --seed 42 --out data\input\mau_thu.tsv

   # Rút bộ mẫu toàn cầu mới không trùng gói với Mẫu 1
   .\.venv\Scripts\python.exe src\lay_mau_common_crawl.py --target 1000000 --blocks 5000 --seed 101 --exclude-blocks data\input\common_crawl_1m_v2.blocks5000_seed42.json --out data\input\mau_toan_cau_moi.tsv

   # Rút thử 100.000 đường link tên miền Việt Nam (.vn)
   .\.venv\Scripts\python.exe src\lay_mau_common_crawl_vn.py --target 100000 --out data\input\mau_vn_thu.tsv
   ```

