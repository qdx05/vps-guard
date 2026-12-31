# Kiểm tra trước phát hành VPS Guard 2.0

Nguồn so sánh là bản ZIP 2.0, SHA-256 `54ee050aa4038c20ae74a1cf9cc48d07df918d12bf0d299b001fe887bfc5d236`. Bản gốc có 19 bài kiểm thử. Nhánh này giữ cấu hình cho ba máy và chưa phát hành image.

## Thay đổi đã kiểm tra

- Khắc phục lỗi bật lại 2FA sau khi dùng mã khôi phục và tắt 2FA. Xóa trạng thái đăng ký cũ và kết thúc phiên khi đổi 2FA.
- Thay HTTP server thử nghiệm bằng Uvicorn một tiến trình. Hạn chế số kết nối, kích thước dữ liệu, thời gian nhận nội dung và số luồng xử lý. Giữ HTTPS tại proxy, cookie Secure, kiểm tra Origin và CSP.
- Dùng kết nối đọc WAL riêng, thêm chỉ mục theo máy, loại và giờ. Giới hạn bản ghi theo mốc trang đầu để sự kiện mới đến không đẩy lặp dòng khi sang trang. Dọn dữ liệu và đổi trạng thái đã xem vẫn có thể làm thay đổi tập kết quả.
- Lưu mốc SSH khi bắt đầu nếu đã có bản ghi. Ghi đăng nhập tin cậy cùng giao dịch với mốc đọc log. Xử lý đuôi log Fail2ban sau khi xoay một lần.
- Không thêm polling mạng, Docker socket hay khóa tin cậy mặc định.

## Phép đo cục bộ

Python 3.13.5 trên Linux x86_64, SQLite 3.46.1. Truy vấn mặc định 25 dòng. Trung vị 31 lần sau một lượt làm nóng, mili giây. Cùng tập dữ liệu giả trong 30 ngày, cùng máy. Bản mới có tính cả thời gian mở kết nối đọc. Đo xử lý lệnh Telegram trong ứng dụng, không gọi mạng. Chỉ so sánh với ZIP 2.0.

| Phép đo | ZIP 30.000 | RC 30.000 | ZIP 100.000 | RC 100.000 |
|---|---:|---:|---:|---:|
| 24 giờ | 0,498 | 0,458 | 1,613 | 0,633 |
| 30 ngày, 3 máy | 14,572 | 1,879 | 56,245 | 6,331 |
| 30 ngày, 1 máy | 9,301 | 1,038 | 27,606 | 3,141 |
| Tìm chuỗi không khớp | 35,151 | 22,616 | 130,448 | 75,394 |
| Lệnh /ssh | 0,111 | 0,120 | 0,117 | 0,106 |

Ở 100.000 dòng, SQLite sau checkpoint tăng từ 24.848 lên 27.908 KiB. Ghi cả lô tăng từ 0,594 lên 0,703 giây trong lần đo này. Tìm nội dung vẫn cần đọc nhiều dòng. Không kết luận mọi thao tác đều nhanh hơn.

## Phạm vi

- 32 bài kiểm thử với Python 3.13 và một bài tích hợp HTTP trên loopback. Gửi mỗi sự kiện hai lần, 60 sự kiện trên ba định danh, đọc song song, kiểm tra kết quả và SQLite integrity_check.
- Chromium tại HTTPS cục bộ, độ rộng 360, 390 và 1.400 px. Đăng nhập, chuyển trang, tạo và thu hồi quy tắc từ dữ liệu giả, mở Telegram và Bảo mật, xuất CSV, đăng xuất.
- Cả sáu file Compose qua config --quiet. Chưa chạy Docker build, image ARM64/AMD64, Coolify, dữ liệu thật hay Telegram thật. Chưa kiểm tra mức RAM trong cgroup. Dùng dữ liệu giả khi diễn tập nâng cấp.
- Bước phê duyệt tiếp theo cần phân biệt build thử không phát hành với push tag main. Sau khi được phép dựng image, cần thử khởi động cả hai kiến trúc, xác nhận quyền đọc log, tính toàn vẹn dữ liệu và đường truyền HTTPS, Telegram trước khi cập nhật production. Không có bảo đảm an toàn tuyệt đối.
