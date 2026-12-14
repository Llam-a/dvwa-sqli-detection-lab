# Detections

Một detection (D1), nằm trong file `.spl` (dán thẳng vào Splunk là chạy được), đã được lưu thành **scheduled alert** trên SPL01.

Detection được kiểm thử theo quy trình:
1. **Kiểm thử dương tính:** chạy trên dữ liệu tấn công, phải bắt được.
2. **Kiểm thử âm tính:** chạy trên traffic bình thường, không được báo. Kết quả 0 luôn đi kèm control check chứng minh khoảng đó **có dữ liệu**.
3. **Kiểm tra cấu hình alert** bằng `| rest`.
4. **Kiểm thử end-to-end:** chạy lại tấn công thật, xác nhận alert tự bật bằng `index=_audit action=alert_fired`.

Thời gian trong file này là ngày 12/12/2026, giờ Việt Nam (+07:00).

---

## D1: SQLi trong access log

**Câu hỏi:** request nào mang chữ ký SQL injection (tautology hoặc UNION) trong query string? (MITRE T1190)

```spl
index=web sourcetype=access_combined
| eval q=urldecode(uri_query)
| where match(q, "(?i)union\s+select|'\s*or\s*'|'='")
| table _time, clientip, uri_path, q, status
```

| Dòng | Ý nghĩa |
|---|---|
| 1 | Chỉ quét access log (`access_combined`), bỏ error log |
| 2 | Giải mã query string. `uri_query` ở dạng URL-encode (`%27`…); `urldecode` đổi về chuỗi đọc được để khớp chữ ký. Tạo field mới `q`, không sửa field gốc |
| 3 | Giữ request có chữ ký SQLi. `(?i)` = không phân biệt hoa thường (chống né kiểu `UnIoN`). Ba chữ ký cách nhau bởi `\|`: `union\s+select` bắt UNION-based; `'\s*or\s*'` bắt tautology kiểu `' OR '`; `'='` bắt tautology kiểu `'1'='1`. `\s*`/`\s+` cho phép số khoảng trắng tùy ý |
| 4 | Hiện giờ, IP, trang, payload đã giải mã, trạng thái |

**Vì sao không khớp chuỗi payload cứng:** mỗi chữ ký khớp với một *kỹ thuật* (UNION, tautology), không khớp đúng một chuỗi cụ thể. Nhờ vậy detection tổng quát hơn là so khớp payload đã biết, mà vẫn giải thích được từng phần.

**Vì sao soi `uri_query` chứ không soi cả `uri`:** ở DVWA low payload đi qua GET nên nằm trong query string. Đây cũng là **giới hạn**: payload qua POST (body) sẽ không bị bắt (xem README chính).

**Cấu hình alert:** chạy 5 phút một lần (`*/5 * * * *`), mỗi lần xem đúng 5 phút gần nhất (`-5m@m` → `now`), báo khi số kết quả > 0, Trigger **Once**, throttle (suppress) 300 giây, severity **4 (High)**.
Đã kiểm tra bằng `| rest /servicesNS/-/-/saved/searches`: `search`, `cron_schedule=*/5 * * * *`, `dispatch.earliest_time=-5m@m`, `dispatch.latest_time=now`, `alert_comparator=greater than`, `alert_threshold=0`, `alert.severity=4` đều khớp.
Ảnh: `screenshots/18-d1-alert-rest.png`.

**Vì sao chu kỳ 5 phút khớp cửa sổ `-5m@m`:** `@m` làm tròn về đầu phút. Lần chạy 23:05:00 quét 23:00:00–23:05:00; lần sau 23:10:00 quét 23:05:00–23:10:00. Hai cửa sổ nối liền, không chồng lấn → mỗi event chỉ bị xét một lần, không bỏ sót, không báo trùng.

**Vì sao Trigger "Once" + throttle, không phải "For each result":** mục tiêu là biết *có* SQLi xảy ra, không cần một alert cho từng payload. "Once" sinh một alert mỗi lần chạy, kèm bảng liệt kê mọi request khớp bên trong. (Ô "suppress by field" chỉ có khi chọn "For each result"; với "Once" chỉ nén toàn alert trong N giây.)

### Kiểm thử

**Dương tính** (Last 24 hours): đúng **2 dòng**, `clientip=192.168.48.50`, lúc 22:32:08 (tautology) và 22:32:29 (UNION). Cả hai payload đã biết đều bị bắt. Ảnh: `screenshots/15-d1-positive.png`.

**Âm tính** — làm hai lớp:

1. Chạy chữ ký trên traffic **không phải Kali** (`clientip!=192.168.48.50`): `count = 0`. Control check: cùng khoảng đó có **34 request bình thường** (30 từ `192.168.48.1`, 2 từ `127.0.0.1`, 2 từ `::1`), nên 0 là thật, không phải thiếu dữ liệu. Ảnh: `screenshots/16-d1-negative.png`, `16-d1-negative-control.png`.
2. Chạy trên chính các request **`id` hợp lệ** (host nhập `id=1..4` trên trang SQLi): cả 4 đều gắn nhãn `khong` (không khớp). Đây là bằng chứng mạnh hơn: detection không bật ngay cả khi người dùng dùng đúng tham số `id`, chứ không chỉ im lặng trên traffic không có query string. Ảnh: `screenshots/17-d1-negative-legit-id.png`.

**Kiểm thử end-to-end:** chạy lại payload UNION từ Kali lúc 23:12:03 và 23:12:09. Lần chạy theo lịch lúc **23:15:00** (quét 23:10–23:15) sinh alert:

```spl
index=_audit action=alert_fired ss_name="WEB01 - D1*"
| table _time, ss_name, severity, sid
| sort -_time
```

Kết quả: **1 dòng**, `_time=23:15:01.493`, `ss_name=WEB01 - D1 - SQLi trong access log`, `severity=4`. Tuy có 2 request khớp, chỉ sinh 1 alert — xác nhận đúng hành vi Trigger **Once**. Ảnh: `screenshots/19-e2e-attack-payloads.png` (2 payload e2e vào index lúc 23:12), `19-d1-next-scheduled.png` (`next_scheduled_time` xác nhận alert còn chạy theo lịch), `19-d1-e2e-alert-fired.png` (alert đã bắn).

Ghi chú (bài học về thời điểm): lần kiểm tra `_audit` đầu tiên lúc 23:08 ra 0 kết quả — không phải alert hỏng, mà payload e2e khi đó chưa vào index (chỉ gửi được lúc 23:12, do có lần Submit qua Firefox không tới server, phải refresh). Lần chạy theo lịch 23:15 (quét 23:10–23:15) mới bắt được. Đây là lý do luôn kiểm tra tại nguồn trước khi kết luận.

---

## Lưu ý về license

Scheduled alert chỉ chạy khi Splunk còn ở bản **Enterprise Trial** (hoặc có license trả phí). Bản **Splunk Free** tắt tính năng này.
