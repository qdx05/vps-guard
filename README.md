# VPS Guard · GHCR

Dashboard và cảnh báo Telegram cho Oracle ARM64 cùng hai VPS AMD64. Cùng một image, chọn vai trò bằng VG_NODE. Không có heartbeat, polling Telegram, cron hoặc tự làm mới trang. Mở dashboard và bấm Làm mới để xem dữ liệu. Kết nối SSH lạ, 5 dòng lỗi từ một IP trong 6 giờ, Fail2ban Ban và thay đổi tệp được theo dõi sẽ tạo sự kiện. Không có thông báo không có nghĩa máy đang online.

## Dùng trực tiếp repo trong Coolify

Tải VPS-Guard-Git.html và mở trên máy của bạn. Trong Coolify tạo ba ứng dụng Private Repository (GitHub App) từ qdx05/vps-guard, nhánh main, Docker Compose, Base Directory /. Mỗi máy chọn đúng Docker Compose Location trong bảng. Cách này chỉ cần Coolify đọc được mã nguồn. Docker dựng image trên máy đích bằng Dockerfile, không cần đăng nhập GHCR. Dùng các biến VG_* ở runtime, tắt Build Variable cho secret. Thiết lập DNS và dùng bot Telegram riêng như hướng dẫn bên dưới. Chỉ chọn một cách triển khai trên mỗi máy.

| Máy | Docker Compose Location | Vai trò |
| --- | --- | --- |
| Oracle | /compose.oracle.yaml | Hub và Agent |
| quynhdx | /compose.quynhdx.yaml | Agent |
| dev-vm | /compose.dev-vm.yaml | Agent |

## Cách dùng image dựng sẵn trên GHCR

Mở Actions → Publish VPS Guard và kiểm tra lần chạy cho phiên bản mã nguồn đã thành công. Workflow đẩy ghcr.io/qdx05/vps-guard:main và tag sha-<commit> cho linux/arm64 và linux/amd64. Có thể chạy thủ công trên main. Chỉ dùng VPS-Guard-GHCR.html khi đã xác nhận image có sẵn.

## Coolify với GHCR và cấu hình dùng chung

1. Để image riêng tư, dùng tài khoản có quyền đọc package và token GitHub classic chỉ có read:packages. Đăng nhập ghcr.io trong Docker Registries trên từng server Coolify. Không đặt token GHCR trong Compose hay trong chat. Nếu package được chủ sở hữu chọn public thì bất kỳ ai cũng đọc được mã trong image.
2. Trước khi deploy, kiểm tra /data đã mount trên từng VPS. Thư mục bind tự tạo ở /data/security-monitor/push-lite/hub và /data/security-monitor/push-lite/agent. Docker rootful và GID theo cấu hình máy đã xác minh. Chỉ bind thư mục state riêng. Tiến trình đổi chủ sở hữu thư mục mới và hạ quyền xuống UID 65532. Agent có quyền đọc các log mà nhóm adm và systemd-journal được đọc. Không dùng Docker socket. Giữ nguyên Docker data-root.
3. Tạo ba service Docker Compose Empty. Dùng compose/oracle.yaml cho máy chính và hai file tương ứng cho máy phụ. Trỏ domain HTTPS tới service hub, port nội bộ 9187. Agent trên Oracle dùng DNS nội bộ hub. Agent máy phụ không cần domain. Nếu đã dùng bản nhúng Python, giữ nguyên các biến VG_* và volume, dừng bản cũ trước khi thay. Không chạy hai phiên cùng DB.
4. Cài mới bằng trình tạo cấu hình offline đi kèm hoặc tự chọn bốn giá trị ngẫu nhiên khác nhau dài 64 ký tự hex cho VG_PASSWORD, VG_LOCAL, VG_QDX và VG_DEV. Hub cần cả bốn, VG_DOMAIN là hostname không có https://, VG_TOKEN là bot Telegram riêng. Máy quynhdx chỉ cần VG_QDX và VG_HUB=https://<domain>. Máy dev-vm chỉ cần VG_DEV và VG_HUB. VG_TRUST mặc định để trống. Chỉ thêm user@IP@SHA256:fingerprint đã đối chiếu, cách nhau bởi dấu phẩy.
5. Đăng nhập bằng admin và VG_PASSWORD. Bấm Kết nối Telegram, đặt webhook của bot riêng, mở liên kết một lần trong 5 phút, bấm Start rồi Làm mới, Gửi tin thử. Bảo vệ trang quản trị qua HTTPS. Cần cho phép Telegram POST /telegram và hai VPS POST /ingest. Giữ header Authorization và X-Telegram-Bot-Api-Secret-Token. Kiểm tra thêm một phiên SSH hợp lệ trên từng VPS để xác nhận cả đường truyền.
6. Khi cập nhật qua GHCR phải kéo lại image trước khi deploy hoặc chọn tag sha-<commit> cụ thể để cố định phiên bản. Sao lưu state khi các container dừng. Không đổi khóa khi chỉ thay image.

## Giới hạn

Chỉ theo dõi SSH journal bền vững, log Fail2ban ở /var/log/fail2ban.log và thay đổi nội dung của /etc/passwd qua bind file (có thể bỏ lỡ khi thay inode). Có thể bỏ lỡ lúc máy tắt hoặc mất log. Hàng đợi 5000 mục, gửi lại với thời gian chờ tăng dần. Kiểm tra log container nếu lỗi xác thực. Không sửa SSH, Fail2ban, firewall hay cấp quyền điều khiển từ Telegram. Không có GeoIP hay Docker Events trong bản này.

## Kiểm thử

Dùng python3 -B -m unittest discover -s tests -v. Dockerfile không cần thực thi mã ARM trên runner x86 vì chỉ sao chép mã Python và dùng image nền đa kiến trúc. Cấu hình và secret chỉ cung cấp lúc chạy.
