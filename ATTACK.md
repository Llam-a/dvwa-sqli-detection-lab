# Ánh xạ MITRE ATT&CK

Kỹ thuật dưới đây có **bằng chứng trong log** của WEB01 (đã truy vấn trên Splunk, index `web`), không chỉ dựa vào "đã chạy trên Kali". Thời gian là ngày 12/12/2026, giờ Việt Nam (+07:00), lấy từ `access.log` tầng nguồn.

| Chiến thuật | Kỹ thuật | Hành động trong lab | Bằng chứng trong log | Detection |
|---|---|---|---|---|
| Initial Access | **T1190** Exploit Public-Facing Application | SQL injection vào tham số `id` của trang DVWA SQL Injection, từ Kali qua Firefox, mức low (GET) | `index=web sourcetype=access_combined clientip=192.168.48.50`: request `GET /dvwa/vulnerabilities/sqli/?id=...` chứa payload SQLi, status 200, lúc 22:32:08 (tautology) và 22:32:29 (UNION) | **D1** |

## Hai kỹ thuật SQLi đã dùng

| Kiểu | Payload (giải mã) | Mục đích | Dấu hiệu trong log |
|---|---|---|---|
| **Tautology** | `id=1' OR '1'='1' -- -` | Phá điều kiện `WHERE user_id = '...'` thành luôn đúng, trả mọi dòng | `bytes` tăng từ 1798 → 1882 (trả nhiều dòng hơn bình thường) |
| **UNION-based** | `id=1' UNION SELECT user, password FROM users -- -` | Ghép một SELECT khác để moi `user` + hash mật khẩu từ bảng `users` | `bytes` tăng lên 2020 (trả 5 user + hash) |

Query gốc của DVWA chỉ chọn 2 cột (First name, Surname), nên UNION phải có đúng 2 cột — ở đây là `user` và `password`.

## Ghi chú về ánh xạ

- **T1190** là ánh xạ chuẩn cho việc khai thác lỗ hổng của ứng dụng web công khai (SQLi, command injection…). SQL injection không có mã kỹ thuật riêng trong ATT&CK; nó là một hình thức của T1190.
- **Không gán kỹ thuật truy cập dữ liệu riêng** cho việc moi bảng `users`. Trong lab, dữ liệu lấy được (hash mật khẩu) chưa được dùng để bước tiếp (crack hash, đăng nhập), nên dừng ở T1190.
- **`status=200` không phân biệt** request tấn công với request bình thường — xem phần điều tra. Bằng chứng SQLi nằm ở **nội dung query string**, không ở mã trạng thái.

## Bằng chứng "tấn công có tác dụng"

Access log không lưu nội dung trang trả về, nên không có bằng chứng trực tiếp rằng hash mật khẩu đã hiển thị. Bằng chứng **gián tiếp** là kích thước phản hồi (`bytes`) tăng theo đúng lượng dữ liệu moi ra:

| Request | bytes | Chênh so với nền |
|---|---|---|
| Mở trang / `id` hợp lệ (đối chứng) | 1798 | 0 |
| Tautology (trả nhiều dòng) | 1882 | +84 |
| UNION (5 user + hash) | 2020 | +222 |

Ảnh: `screenshots/14-bytes-comparison.png`.

## Kỹ thuật/biến thể chưa làm

- **Blind SQLi** (dựa trên thời gian hoặc boolean): chưa thực hiện, nên D1 chưa được thử với loại này.
- **SQLi qua POST**: trang login DVWA dùng POST, payload sẽ nằm trong body — access log không ghi body, nằm ngoài phạm vi kịch bản.
- **Né tránh chữ ký** (mã hóa kép, comment xen giữa như `UNI/**/ON SELECT`): chưa thử.
