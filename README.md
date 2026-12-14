# DVWA SQL Injection Detection Lab: Phát hiện SQLi trong Apache access log bằng Splunk

Lab dựng một web server **DVWA trên Apache**, đẩy access log vào Splunk (index `web`), tấn công **SQL injection** từ Kali (kiểu *tautology* và *UNION-based*), điều tra trong Splunk rồi viết một detection và kiểm thử đầy đủ.

Đây là Kịch bản 4 trong home lab SOC (Splunk + Active Directory). Mọi nội dung trong repo **đều đã chạy và kiểm chứng** trong lab. Các phân tích sâu hơn được tách sang [`PHU-LUC.md`](PHU-LUC.md).

## Kết quả

- Dựng được đường log hoàn chỉnh: `web01` → Universal Forwarder → SPL01, index `web`, hai nguồn `access_combined` (access.log) và `apache_error` (error.log).
- Tái dựng được cuộc tấn công SQLi từ access log: xác định IP tấn công, hai kỹ thuật (tautology + UNION), và bằng chứng gián tiếp cho thấy dữ liệu đã bị moi ra (kích thước phản hồi tăng theo lượng dữ liệu trả về).
- **1 detection** (D1 – SQLi trong access log) đã lưu thành scheduled alert, kiểm thử dương tính, âm tính (có control check) và **end-to-end** (alert tự bật khi tấn công lại).

## Môi trường lab

| Máy | IP | Vai trò | Phiên bản |
|---|---|---|---|
| SPL01 | 192.168.48.20 | Splunk Enterprise (Trial) | — |
| **WEB01** | **192.168.48.40** | **Web server mục tiêu** | Ubuntu Server 24.04.5 LTS; Apache 2.4.58; PHP 8.3.6; MariaDB 10.11.14; Splunk Universal Forwarder 10.6.2.5 |
| Kali | 192.168.48.50 | Máy tấn công | — |
| Host | 192.168.48.1 | Máy của admin (trình duyệt dựng lab) | — |

Mạng VMware NAT, 192.168.48.0/24, gateway `.2`. Các phiên bản ghi `—` là không kiểm tra lại trong kịch bản này; phiên bản Splunk Enterprise Trial được suy ra từ việc scheduled alert chạy được (Splunk Free tắt tính năng này).

**Cấu hình cố ý yếu trên WEB01** (mô phỏng một web app dễ tấn công):
- DVWA đặt ở mức bảo mật **low** (`default_security_level = low` trong `config.inc.php`). Ở mức này form SQL Injection gửi bằng **GET** và không có phòng thủ (prepared statement).
- Tài khoản DB của DVWA dùng mật khẩu mặc định yếu (`p@ssw0rd`), đúng giá trị mẫu của DVWA.
- DVWA commit `5c41a21` (ngày 11/12/2026).

## Cấu trúc repo

```text
.
├── README.md                  # File này (phần chính, đơn giản)
├── PHU-LUC.md                 # Ghi chú nâng cao (phân tích sâu, bài học, câu hỏi mở)
├── ATTACK.md                  # Ánh xạ MITRE ATT&CK
├── detections/                # File .spl + giải thích từng dòng và kết quả kiểm thử
├── config/                    # inputs.conf/outputs.conf của forwarder, tóm tắt cấu hình DVWA
├── investigation/queries.md   # Các query điều tra đã chạy
└── screenshots/               # Ảnh chụp từng bước
```

---

## 1. Dựng lab

**WEB01:** Ubuntu Server 24.04.5, IP tĩnh `192.168.48.40`, múi giờ Việt Nam (Asia/Ho_Chi_Minh), SSH hoạt động.
Ảnh: `screenshots/01-web01-hostnamectl-ip.png`, `01-web01-timedatectl.png`.

**Cài LAMP + DVWA:**
- Cài `apache2`, `mariadb-server`, `php`, `libapache2-mod-php`, `php-mysql`, `php-gd`. Cả ba dịch vụ chạy, trang mặc định trả `200`. Ảnh: `02-web01-lamp-versions.png`.
- Tạo database `dvwa` và user `dvwa@localhost`. Xác nhận user đăng nhập được qua TCP `127.0.0.1`, và MariaDB chỉ lắng nghe trên `127.0.0.1:3306` (Kali không nối thẳng vào DB được — mọi tấn công phải đi qua web). Ảnh: `02-web01-mariadb-listen.png`.
- Clone DVWA (commit `5c41a21`), đặt security level `low`, khởi tạo database từ trình duyệt, đăng nhập `admin`. Bảng `users` có 5 user (ground truth cho UNION). Ảnh: `02-dvwa-config-grep.png`, `02-dvwa-login-low.png`, `02-dvwa-users-table.png`.

**Gửi log về Splunk:**
- Tạo index `web` trên SPL01 **trước** khi cấu hình forwarder (nếu index chưa tồn tại, Splunk bỏ dữ liệu). Ảnh: `03-spl01-index-web.png`.
- Cài Universal Forwarder trên WEB01, trỏ về `192.168.48.20:9997`. Kiểm tra log nội bộ của forwarder đã về Splunk (`index=_internal host=web01`) trước khi cấu hình đọc access log. Ảnh: `03-uf-internal-from-web01.png`.
- Forwarder đọc hai file (`config/splunkforwarder/inputs.conf`):

  | File | Sourcetype | Nội dung |
  |---|---|---|
  | `/var/log/apache2/access.log` | `access_combined` | Mọi request HTTP (IP, method, URL + query string, status, bytes, user-agent) |
  | `/var/log/apache2/error.log` | `apache_error` | Lỗi Apache/PHP |

  Ảnh: `03-uf-inputs-conf.png`, `03-uf-inputs-btool.png`, `03-splunk-web-two-sourcetypes.png`.
- Kiểm tra dữ liệu: `access_combined` tách field tự động (`clientip`, `method`, `uri`, `status`, `bytes`, `useragent`); số event khớp với các IP đã biết; `_time` của error.log parse đúng dù error.log không ghi múi giờ. Ảnh: `03-splunk-web-clientip.png`, `03-splunk-apache-error-time.png`.

---

## 2. Kịch bản tấn công (thực hiện từ Kali)

Tấn công thủ công qua Firefox trên Kali, mức DVWA low. Form gửi bằng GET nên payload nằm trong query string và Apache ghi lại đầy đủ.

Timeline chính thức lấy từ **`/var/log/apache2/access.log`** trên WEB01 (tầng nguồn, trước đường UF → Splunk), không lấy từ mốc giờ ghi tay (xem bài học về ground truth trong `PHU-LUC.md`). Tất cả từ `192.168.48.50`.

| Thời gian (+07:00) | Kỹ thuật | Payload (giải mã) |
|---|---|---|
| 22:32:08 | Tautology | `id=1' OR '1'='1' -- -` |
| 22:32:29 | UNION-based | `id=1' UNION SELECT user, password FROM users -- -` |
| 23:12:03 | UNION-based | (lặp lại, cho kiểm thử end-to-end) |
| 23:12:09 | UNION-based | (lặp lại, cho kiểm thử end-to-end) |

Ảnh: `screenshots/05-kali-precheck.png` (precheck + ground truth trên Kali), `12-ground-truth.png` (file ground-truth.txt), `14-attacker-requests.png` (payload trong access log — bằng chứng chính).

---

## 3. Điều tra trên Splunk

Các query đã chạy: [`investigation/queries.md`](investigation/queries.md). Ánh xạ MITRE: [`ATTACK.md`](ATTACK.md).

### Ba sự thật dùng để thiết kế detection

1. **Mã trạng thái vô dụng.** Mọi request, kể cả hai payload tấn công, đều trả `status=200`. Ở DVWA low, câu SQL đúng hay sai đều trả trang `200`. Không thể phát hiện SQLi bằng status code.
2. **Dấu hiệu nằm trong query string.** Payload (dấu `'`, `UNION SELECT`, `--`) nằm trong `uri_query`, ở dạng URL-encode (`%27` = `'`…). Phải giải mã (`urldecode`) để khớp chữ ký trên chuỗi đọc được.
3. **Kích thước phản hồi cho biết tấn công có tác dụng.** Access log không lưu nội dung trang, nhưng lưu `bytes`:

   | Request | bytes |
   |---|---|
   | Mở trang / `id` hợp lệ (đối chứng) | 1798 |
   | Tautology | 1882 |
   | UNION (5 user + hash) | 2020 |

   `bytes` tăng theo đúng lượng dữ liệu moi ra → bằng chứng gián tiếp rằng ứng dụng trả thêm dữ liệu, không chỉ nhận payload.

### error.log trống (câu hỏi mở đã trả lời)

Trong cửa sổ tấn công, `sourcetype=apache_error` **không có** dòng lỗi SQL nào. Cả hai payload đều là cú pháp SQL hợp lệ (tautology, và UNION đúng số cột) nên MariaDB chạy xong, không ném lỗi. Kết luận: **error.log chỉ bắt được SQLi khi payload làm hỏng cú pháp; payload "sạch" không để lại dấu ở đây.** Vậy access log là nguồn chính, error log chỉ là phụ. (Nguồn `apache_error` vẫn hoạt động — đã xác nhận có event khởi động/tắt Apache.)

---

## 4. Detection

Chi tiết từng dòng SPL và kết quả kiểm thử: [`detections/README.md`](detections/README.md).

| | Detection | Câu hỏi | Severity |
|---|---|---|---|
| **D1** | SQLi trong access log | Request nào mang chữ ký SQLi (tautology / UNION) trong query string? | High |

| | Bắt được tấn công | Không báo sai với traffic bình thường | Tự bật khi tấn công lại (end-to-end) |
|---|---|---|---|
| D1 | ✅ (2/2 payload) | ✅ (cả traffic không tham số lẫn `id` hợp lệ) | ✅ (bắn lúc 23:15:01) |

---

## 5. Giới hạn

- **Chỉ bắt payload trong GET.** Ở DVWA low, form SQLi gửi bằng GET nên payload nằm trong `uri_query`. Nếu ứng dụng gửi bằng **POST** (như trang login DVWA), payload nằm trong body mà access log **không ghi body** → detection này bỏ sót. Đây là giới hạn của việc dựa vào access log.
- **Chữ ký bám theo kỹ thuật đã quan sát.** `union\s+select`, `' or '`, `'='` bắt được tautology và UNION kinh điển, nhưng kẻ tấn công có thể né bằng mã hóa khác, comment xen giữa (`UNI/**/ON`), hoặc kỹ thuật khác (blind SQLi dựa trên thời gian). Chưa thử các biến thể này.
- **`urldecode` chạy lúc search** nên chậm trên dữ liệu lớn; lab nhỏ nên chấp nhận được.
- **Chữ ký `'='` và `' or '` có thể báo nhầm** trên ứng dụng khác có dấu nháy đơn hợp lệ trong tham số (tên có dấu `'`, tiếng Pháp…). Mới thử trên tham số `id` của DVWA, chưa thử trên ứng dụng thật.
- **Alert cần Splunk Enterprise Trial** hoặc license trả phí. Splunk Free tắt tính năng này.

## 6. Bài học

- **Status code không dùng để phát hiện SQLi** — phải soi nội dung query string.
- **Kết quả 0 chỉ có ý nghĩa khi có control check** chứng minh khoảng đó có dữ liệu (áp dụng ở cả negative test lẫn khi điều tra error.log).
- **Giờ ghi tay không đáng tin** khi thao tác qua trình duyệt (Submit có lần không tới server, phải refresh). Lấy giờ chính thức từ `access.log` tầng nguồn.
- **`grep` khớp cả dòng, kể cả trường Referer** — khi lọc log thô phải lọc đúng trường (`awk` theo `$7`), không lọc trên cả dòng.

Các ghi chú sâu hơn (phân tích `bytes`, bài học ground truth, khớp giả của grep, câu hỏi mở): [`PHU-LUC.md`](PHU-LUC.md).
