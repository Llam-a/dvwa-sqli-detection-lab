# Tóm tắt cấu hình DVWA (WEB01)

Không đưa cả file `config.inc.php` vào repo. Dưới đây là các giá trị quan trọng để tái hiện lab. Mật khẩu ở đây là **giá trị mặc định của DVWA**, cố ý yếu cho lab, không phải bí mật.

| Khóa (trong `dvwa/config/config.inc.php`) | Giá trị | Ghi chú |
|---|---|---|
| `db_server` | `127.0.0.1` | Kết nối TCP tới MariaDB cục bộ |
| `db_database` | `dvwa` | |
| `db_user` | `dvwa` | User chỉ đăng nhập từ `localhost` |
| `db_password` | `p@ssw0rd` | Mặc định DVWA (yếu, chủ đích) |
| `default_security_level` | `low` | Sửa từ `impossible` → `low` bằng `sed`. Mức low: form SQLi gửi GET, không có prepared statement |

Ảnh: `screenshots/02-dvwa-config-grep.png` (các giá trị `db_*` + commit `5c41a21` + `setup.php` trả 200).

## Phiên bản (đã kiểm chứng trên WEB01)

| Thành phần | Phiên bản |
|---|---|
| DVWA | commit `5c41a21` (11/12/2026) |
| Apache | 2.4.58 (Ubuntu) |
| PHP | 8.3.6 |
| MariaDB | 10.11.14 |

## Lệnh database (đã chạy)

```sql
CREATE DATABASE dvwa;
CREATE USER 'dvwa'@'localhost' IDENTIFIED BY 'p@ssw0rd';
GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'localhost';
FLUSH PRIVILEGES;
```

Quyền chỉ cấp trên database `dvwa`, nên thiệt hại khi SQLi nằm trong phạm vi database này.

## Bảng trong database dvwa (ground truth)

Sau khi "Create / Reset Database", bảng `users` có 5 user: `admin`, `gordonb`, `1337`, `pablo`, `smithy`. Ngoài ra còn các bảng `guestbook`, `access_log`, `payroll`, `security_log` (DVWA bản mới có 5 bảng, không phải 2 như nhiều tài liệu cũ). Đây là dữ liệu mà UNION-based SQLi moi ra.
