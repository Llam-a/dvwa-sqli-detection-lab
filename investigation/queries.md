# Các query điều tra đã chạy

Index `web`, giờ Việt Nam (+07:00). Chỉ liệt kê các query **đã thực sự chạy** trong lab. Mỗi query có ảnh kết quả tương ứng trong `screenshots/`.

---

## 1. Kiểm tra dữ liệu đã vào index `web` chưa

```spl
index=web
| stats count by host, source, sourcetype, clientip
```

Xác nhận: `host=web01`, hai nguồn `access.log`/`error.log`, sourcetype `access_combined`/`apache_error`, và field `clientip` được tách tự động. Các IP khớp với traffic đã biết (`192.168.48.1`, `127.0.0.1`, `::1`). Ảnh: `screenshots/03-splunk-web-clientip.png`.

---

## 2. Liệt kê request từ máy tấn công

```spl
index=web sourcetype=access_combined clientip=192.168.48.50
| table _time, method, uri, status, useragent
| sort _time
```

Dùng để tách request tấn công (user-agent Firefox) khỏi request precheck (`curl`). Ảnh: `screenshots/14-attacker-requests.png`.

---

## 3. Lọc request có dấu hiệu SQLi (giải mã payload)

```spl
index=web sourcetype=access_combined
| eval q=urldecode(uri_query)
| search q="*'*"
| table _time, clientip, method, uri_path, q, status
| sort _time
```

`urldecode` đổi `%27`… về `'` để đọc payload; lọc theo dấu nháy đơn (ký tự cốt lõi để thoát khỏi chuỗi SQL). Kết quả: 2 dòng, đọc được `id=1' OR '1'='1' -- -` và `id=1' UNION SELECT user,password FROM users -- -`, đều từ `192.168.48.50`. Ảnh: `screenshots/14-sqli-decoded.png`.

---

## 4. So sánh kích thước phản hồi (tấn công có tác dụng không)

```spl
index=web sourcetype=access_combined uri_path="/dvwa/vulnerabilities/sqli/"
| eval q=urldecode(uri_query)
| table _time, clientip, q, status, bytes
| sort _time
```

Gồm cả request mở trang (không payload) để đối chứng. Kết quả: nền 1798 byte, tautology 1882, UNION 2020 → `bytes` tăng theo lượng dữ liệu moi ra. Ảnh: `screenshots/14-bytes-comparison.png`.

---

## 5. Kiểm tra error.log trong cửa sổ tấn công

```spl
index=web sourcetype=apache_error earliest=-30m
| table _time, _raw
| sort _time
```

Kết quả: 0 dòng lỗi SQL — hai payload là cú pháp hợp lệ nên MariaDB không ném lỗi. (Nguồn `apache_error` vẫn hoạt động: có event khởi động/tắt Apache ngoài cửa sổ này.) Ảnh: `screenshots/14-error-log-empty.png`.

---

## 6. Timeline chính thức từ access.log tầng nguồn (trên WEB01)

Lấy giờ từ file gốc thay vì giờ ghi tay (bị lệch, xem `PHU-LUC.md`). Lọc đúng trường URL (`$7`) để tránh khớp giả qua trường Referer:

```bash
sudo awk '$1=="192.168.48.50" && $7 ~ /sqli\/\?id=/ {print $4, $5}' /var/log/apache2/access.log
```

Kết quả 4 dòng: 22:32:08, 22:32:29, 23:12:03, 23:12:09 (+0700).
