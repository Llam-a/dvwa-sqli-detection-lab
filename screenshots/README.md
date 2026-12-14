# Ảnh chụp

## Đã có trong gói (28 ảnh)

### 1. Dựng lab
- `01-web01-hostnamectl-ip.png` — hostname/OS/IP tĩnh .40, route, ping SPL01, nc 9997
- `01-web01-timedatectl.png` — múi giờ Asia/Ho_Chi_Minh, clock synchronized
- `02-web01-lamp-versions.png` — Apache 2.4.58 / PHP 8.3.6 / MariaDB 10.11.14, dịch vụ active, 200
- `02-web01-mariadb-listen.png` — user dvwa + `ss -tlnp`: 3306 chỉ nghe 127.0.0.1, 80 mở ra ngoài
- `02-dvwa-config-grep.png` — giá trị `db_*` trong config.inc.php + commit `5c41a21` + setup.php 200
- `02-dvwa-login-low.png` — DVWA sau đăng nhập, Security Level: low, menu SQL Injection
- `02-dvwa-users-table.png` — 5 bảng + 5 user trong bảng users + đếm IP access.log
- `03-spl01-index-web.png` — index `web` đã tạo (rest), đối chứng index `linux`
- `03-uf-internal-from-web01.png` — `index=_internal host=web01`, 10 file log nội bộ
- `03-uf-inputs-conf.png` — nội dung inputs.conf (2 stanza access/error)
- `03-uf-inputs-btool.png` — btool inputs: index=web, sourcetype=access_combined, User=splunkfwd
- `03-splunk-web-two-sourcetypes.png` — access_combined (34) + apache_error (8)
- `03-splunk-web-clientip.png` — stats by host/source/sourcetype/clientip
- `03-splunk-apache-error-time.png` — _time error.log khớp _raw (dù error.log không ghi múi giờ)

### 2. Tấn công / ground truth
- `05-kali-precheck.png` — export TZ + ip + curl precheck + ghi ground truth
- `12-ground-truth.png` — file ground-truth.txt

### 3. Điều tra
- `14-attacker-requests.png` — request từ 192.168.48.50 trong access log
- `14-sqli-decoded.png` — payload giải mã qua urldecode (2 dòng)
- `14-bytes-comparison.png` — bytes nền 1798 vs tautology 1882 vs UNION 2020
- `14-error-log-empty.png` — apache_error 0 kết quả trong cửa sổ tấn công

### 4. Detection
- `15-d1-positive.png` — positive test, 2 dòng
- `16-d1-negative.png` — negative test count=0
- `16-d1-negative-control.png` — control: 34 request bình thường
- `17-d1-negative-legit-id.png` — id=1..4 hợp lệ, cột hit toàn "khong"
- `18-d1-alert-rest.png` — cấu hình alert qua | rest
- `19-e2e-attack-payloads.png` — 2 payload e2e vào index lúc 23:12
- `19-d1-next-scheduled.png` — rest: is_scheduled=1, next_scheduled_time 23:15
- `19-d1-e2e-alert-fired.png` — _audit action=alert_fired, 1 dòng lúc 23:15:01

Cuộc tấn công SQLi được chứng minh bằng chính access log (`14-attacker-requests.png`, `14-sqli-decoded.png`), không dựa vào ảnh chụp form trình duyệt.
