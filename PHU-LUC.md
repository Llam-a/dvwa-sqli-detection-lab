# Phụ lục — ghi chú nâng cao

Các phân tích sâu hơn, tách khỏi README chính cho gọn. Mọi mục ở đây đều dựa trên dữ liệu thật đã chạy.

## 1. `bytes` làm bằng chứng gián tiếp "tấn công thành công"

Access log (`access_combined`) không lưu nội dung trang trả về, nên không có bằng chứng trực tiếp rằng hash mật khẩu đã hiển thị trên màn hình. Nhưng field `bytes` (số byte Apache trả về) đủ để suy luận:

| Request | bytes |
|---|---|
| Mở trang / `id` hợp lệ | 1798 |
| Tautology | 1882 |
| UNION (5 user + hash) | 2020 |

Hai request đối chứng bằng nhau đúng 1798. Payload trả càng nhiều dữ liệu, `bytes` càng lớn. Mức tăng ở đây nhỏ (vài trăm byte) vì trang DVWA chủ yếu là HTML tĩnh, phần dữ liệu động chiếm tỉ lệ nhỏ; nhưng xu hướng tăng đơn điệu theo lượng dữ liệu moi ra là nhất quán. Trong môi trường thật, một UNION moi cả bảng lớn sẽ làm `bytes` tăng vọt rõ hơn — có thể dùng `bytes` bất thường làm một tín hiệu phụ cho detection.

## 2. Bài học ground truth: giờ ghi tay không đáng tin

Kế hoạch ban đầu (học từ KB3): ghi một dòng `echo "$(date) | payload"` vào `ground-truth.txt` **trước** mỗi lần tấn công. Thực tế trong KB4 cách này hỏng:

- Khi tấn công qua Firefox, nhiều lần bấm Submit nhưng request **không tới server** (phải refresh trang rồi Submit lại). Lệnh `echo` đã chạy, nhưng request thật đến Apache muộn hơn — có lần lệch tới **12 phút** (ghi tay ~23:00, request thật 23:12).
- Kết luận: với tấn công qua trình duyệt, **không ghi giờ bằng tay**. Lấy giờ chính thức từ `access.log` tầng nguồn trên WEB01, vốn ghi đúng thời điểm Apache nhận request.

Ground truth vẫn giữ phần **độc lập với Splunk**: IP tấn công (`192.168.48.50`), hai kỹ thuật, thứ tự. Chỉ bỏ cột giờ ghi tay.

## 3. Khớp giả của grep qua trường Referer

Khi dựng timeline từ `access.log`, lệnh đầu tiên dùng:

```bash
sudo grep '^192.168.48.50 ' /var/log/apache2/access.log | grep 'sqli/?id=' | awk '{print $4, $5, $7}'
```

Kết quả lọt một dòng `/dvwa/login.php` (URL `$7` **không** chứa `sqli/?id=`). Nguyên nhân: `grep` khớp **toàn bộ dòng log**, mà dòng `login.php` đó có trường **Referer** (`$11`) trỏ về trang `sqli/?id=...` (do bấm refresh/đăng nhập lại từ trang SQLi). Grep bắt nhầm theo Referer.

Sửa bằng cách lọc đúng trường URL:

```bash
sudo awk '$1=="192.168.48.50" && $7 ~ /sqli\/\?id=/ {print $4, $5}' /var/log/apache2/access.log
```

`awk` so khớp riêng `$1` (IP) và `$7` (URL), loại được dòng khớp qua Referer. Bài học: khi lọc log thô, lọc theo **trường cụ thể**, không grep trên cả dòng — đúng tinh thần KB3 (detection dựa vào cấu trúc log, không vào từ khóa trôi nổi).

## 4. Vì sao error.log parse đúng giờ dù không ghi múi giờ

Timestamp của `error.log` dạng `[Sat Dec 12 21:49:39.233261 2026]` **không có offset múi giờ** (khác `access.log` có `+0700`). Dù vậy `_time` trong Splunk vẫn trùng từng mili giây với `_raw`. Lý do: Universal Forwarder gắn kèm múi giờ của WEB01 (đã đặt `Asia/Ho_Chi_Minh`) khi gửi, và Splunk dùng múi giờ đó để parse. Nếu để WEB01 ở UTC như lúc mới cài, error.log sẽ bị lệch 7 tiếng — đây là lý do bước đầu đã đổi múi giờ hệ thống trước khi cài Apache.

## 5. Câu hỏi mở (chưa làm)

- **Biến thể né chữ ký:** D1 dựa trên `union\s+select`, `' or '`, `'='`. Chưa thử các biến thể né tránh: comment xen giữa (`UNI/**/ON SELECT`), mã hóa kép (`%2527`), hay dùng hàm thay toán tử. Một hướng mở rộng là bổ sung chữ ký và đo lại.
- **Blind SQLi:** chưa thực hiện. Loại này không moi dữ liệu trực tiếp mà dựa trên thời gian phản hồi hoặc khác biệt boolean, nên `bytes` và nội dung query string có thể khác hẳn — cần kịch bản riêng.
- **Chữ ký `'='`/`' or '` trên ứng dụng thật:** mới thử không báo nhầm trên tham số `id` của DVWA. Ứng dụng có tham số chứa dấu nháy đơn hợp lệ (tên riêng, tiếng Pháp) có thể làm detection báo nhầm — cần đo tỉ lệ false positive trên traffic thật trước khi dùng.
