# VPS Guard 3.7.0

Hub dùng image đầy đủ, Agent có image gọn riêng. Mặc định chỉ gửi sự kiện, không có heartbeat, không truy vấn Coolify định kỳ và không gắn Docker socket. Dashboard chỉ cập nhật khi mở hoặc thao tác. Có giao diện sáng và tối. Trên iPhone dùng Safari → Chia sẻ → Thêm vào Màn hình chính. Trang cần có mạng, không lưu bản sao ngoại tuyến của dữ liệu quản trị.

## Lỗi bên trong từng ứng dụng Docker · 3.7

1. Pull và triển khai lại Hub trước, sau đó cập nhật Agent trên máy chạy ứng dụng. Oracle vẫn dùng chung Compose. Giữ /state và các biến hiện tại. Không cần Coolify API, Docker socket hoặc dịch vụ vps-guard-events cho tính năng này.
2. Trong Compose **của ứng dụng cần theo dõi**, đặt khối sau cùng cấp với image trong từng service đã chọn. Nếu đã có logging, kiểm tra ảnh hưởng trước khi đổi driver, không khai báo hai lần. Triển khai lại để Docker tạo lại container. Nên thử trên một dịch vụ trước.

```yaml
    logging:
      driver: journald
      options:
        tag: "vps-guard-app"
```

3. Xem **Ứng dụng → Lỗi ứng dụng → Xem lỗi** và bộ lọc Nhật ký. Tắt hoặc bật Telegram theo VPS tại phần thông báo. Để ngừng theo dõi, khôi phục cấu hình logging trước đó và tạo lại container.

Agent đọc sự kiện mới từ journal có tag trên. Bản Compose chuẩn gắn /var/log chỉ đọc và cần journal bền vững trên Ubuntu. Xem log gốc bằng `docker logs --tail 50 TEN_CONTAINER` tại VPS. [Docker journald](https://docs.docker.com/engine/logging/drivers/journald/) lưu cả đầu ra gốc trên máy theo chính sách dung lượng và thời hạn của systemd. Theo dõi dung lượng bằng `journalctl --disk-usage`. Khác với thời hạn lưu cảnh báo trên Hub thuộc nhóm Ứng dụng và Docker.

- Xét tối đa 4 KiB đầu mỗi bản ghi stdout/stderr. Nhận diện theo mẫu mức lỗi, JSON, ngoại lệ, lỗi kết nối, cơ sở dữ liệu, quá thời gian, bộ nhớ, dung lượng và HTTP 5xx. Có thể bỏ sót hoặc nhận nhầm. Không đọc tệp riêng trong container hay suy ra trạng thái phục hồi. Tên container Docker tối đa 120 ký tự. Container đổi tên sau triển khai được tính riêng.
- Cảnh báo đầu tiên của từng nhóm lỗi trên mỗi container gửi ngay. Sau 5 phút chỉ gửi số dòng lặp nếu có, không gửi thêm Telegram cho bản tổng hợp. Không chuyển nội dung dòng log qua mạng hoặc lưu trong SQLite. Tên container xuất hiện trong cảnh báo nên tránh đặt bí mật trong tên.
- Thống kê 24 giờ gần nhất tính số dòng khớp, không phải số sự cố. Bộ đếm lặp trong RAM có thể sai lệch khi khởi động lại, journal xoay vòng hoặc giới hạn tốc độ. Giới hạn 512 nhóm đồng thời trên một Agent và báo lỗi giám sát khi quá tải. Lần đầu khởi chạy chỉ đọc từ cuối journal. Không có dữ liệu không có nghĩa là ứng dụng khỏe.


## Nhật ký trên Hub 3.6

Từ bản 3.5.1 chỉ cần pull và triển khai lại Hub Oracle, giữ nguyên /state và Compose chung. Agent 3.5.1 tiếp tục hoạt động. Không có biến mới.

- Bộ đếm chưa xem tính toàn bộ cảnh báo đang lưu trên Hub, kể cả các máy và ngày ngoài bộ lọc. Tự đánh dấu khi mở chi tiết từng sự kiện mặc định bật. Có thể tắt trên trình duyệt. Trạng thái đã xem dùng chung cho các phiên quản trị, không thay đổi thông báo Telegram.
- Chọn từng dòng hoặc Chọn trang rồi bấm Đã xem hoặc Mở lại. Đã xem theo bộ lọc áp dụng cho mọi trang theo máy, thời gian, loại, từ khóa, mức độ, trạng thái và quốc gia đang hiển thị. Đã xem tất cả áp dụng cho toàn bộ nhật ký Hub. Hub giới hạn thao tác tại mốc bản ghi khi tải dữ liệu, kể cả khi tin mới có dấu thời gian cũ. Nếu mốc này đã bị dọn, hãy tải lại trang.
- Bật Gom quét và chặn theo IP để xem tổng số cảnh báo, số chưa xem và thời điểm đầu, cuối theo VPS, loại và IP. Mở nhóm để xem từng bản ghi. Chọn nhóm sẽ xử lý tất cả bản ghi khớp trong nhóm. Số lần là số sự kiện Agent gửi sau khi lọc trùng. Đăng nhập vẫn hiện riêng. CSV vẫn xuất từng bản ghi, tối đa 1.000 dòng.
- Hai tùy chọn hiển thị lưu trên trình duyệt. Khi bấm Lưu trữ có thể xem dung lượng SQLite, WAL và phần có thể tái sử dụng. Xóa bản ghi giải phóng trang cho lần ghi sau, kích thước tệp có thể giữ nguyên.

### Thời hạn theo loại

Nâng cấp giữ chính sách cũ cho tới khi bạn xác nhận lịch mới. Vào **Nhật ký → Lưu trữ → Điền lịch đề xuất → Xem trước khi lưu**. Điều chỉnh từng ô từ 1 đến 90 ngày. Màn hình xác nhận hiển thị số bản ghi hiện đã quá hạn. Lưu cần mật khẩu và mã TOTP nếu đã bật. Nên sao lưu nếu cần giữ lịch sử cũ. Dữ liệu quá hạn bắt đầu được dọn sau khi lưu.

| Dữ liệu trên Hub | Đề xuất |
|---|---:|
| Cảnh báo quét SSH và SSH tin cậy | 7 ngày |
| Fail2ban | 14 ngày |
| Đăng nhập ngoài danh sách tin cậy | 90 ngày |
| Hệ thống, tệp, lỗi giám sát, tài nguyên | 30 ngày |
| Docker, lịch sử ứng dụng và sự cố đã đóng | 30 ngày |
| Thao tác quản trị | 90 ngày |

Lịch mới thay thế VG_RETENTION_DAYS và giới hạn số dòng cũ của lịch sử ứng dụng, sự cố đã đóng và thao tác quản trị. Hub dọn cục bộ khoảng mỗi giờ kể cả lúc ít sự kiện. Sự cố đang mở được giữ lại. Cửa sổ nhận diện nguồn SSH mới vẫn là 30 ngày. Không đổi dữ liệu /state của Agent, nhật ký Linux, tin Telegram hay bản sao lưu. Tăng số ngày không phục hồi dữ liệu đã bị xóa.

## Website và SSL trên Hub 3.5

Nếu đang dùng 3.4, chỉ cập nhật Hub trên Oracle. Giữ nguyên Compose chung, khóa, volume và Agent. Vào **Ứng dụng → Website & SSL** để thêm tên miền, bật, tắt, thay chu kỳ hoặc gỡ ngay. Thay đổi cần mật khẩu quản trị và mã TOTP nếu đã bật. Danh sách nằm trong SQLite của Hub. Không cần triển khai lại khi chỉnh từng website.

### Chọn cách nhận website

1. **Thủ công**. Không cần API. Thêm hostname công khai do bạn quản lý, ví dụ app.example.org.
2. **Webhook**. Nếu đã kết nối webhook Coolify, khi không cấu hình API, một lần triển khai thành công có trường fqdn có thể thêm tên miền vào danh sách chờ. Không nhập preview. Không tự kiểm tra website mới cho tới khi bạn bật. Không cần khóa API cho chế độ này.
3. **Đồng bộ API**. Dùng cho website đã tồn tại và nhiều máy chủ. Tạo token Coolify riêng chỉ có quyền read, phạm vi đúng team. Bật API trên Coolify và cho phép Hub truy cập. Thêm hai dòng dưới vào environment của hub trong Compose cũ nếu chưa có. Compose mẫu Oracle đã chứa hai dòng này.

```yaml
      VG_COOLIFY_URL: "${VG_COOLIFY_URL:-}"
      VG_COOLIFY_TOKEN: "${VG_COOLIFY_TOKEN:-}"
```

Trong Coolify, đặt VG_COOLIFY_URL bằng địa chỉ HTTPS của bảng quản trị Coolify, ví dụ https://coolify.example.org, không kèm /api/v1. Đặt VG_COOLIFY_TOKEN bằng token read, không dùng token Telegram. Không chia sẻ token hay đưa vào Agent. Cập nhật Hub một lần. Kiểm tra **Ứng dụng → Website & SSL**, bấm **Làm mới** để xem kết quả. **Đồng bộ ngay** chỉ yêu cầu lấy lại danh sách một lần, xử lý ở nền.

Hub đọc GET /api/v1/servers và GET /api/v1/servers/{uuid}/domains cho từng máy. Ba máy tương ứng bốn yêu cầu mỗi đợt. Chỉ đồng bộ khi Hub khởi động, người quản trị yêu cầu hoặc nhận webhook deployment_success, status_changed, test. Không có lịch quét API. Các sự kiện gần nhau được gom với khoảng nghỉ 120 giây sau mỗi đợt tự động. API trả lỗi hoặc không có máy thì giữ danh sách. Không lưu phản hồi gốc.

- Khi có API, webhook chỉ kích hoạt đồng bộ. Nguồn dữ liệu là danh sách từ API. **Tự bật website mới** mặc định tắt. Khi bật, chỉ tên miền API mới ở các lần đồng bộ tiếp theo bắt đầu kiểm tra mỗi 15 phút. Website cũ, website đã tắt và lịch riêng giữ nguyên.
- Website do API quản lý bị gỡ sau hai đợt thành công liên tiếp không còn tên miền. Nếu Coolify không gửi sự kiện xóa, dùng Đồng bộ ngay. Thay đổi phạm vi quyền cũng có thể làm tên miền biến mất. Tắt để giữ tùy chọn khi tên miền vẫn còn trên Coolify. Gỡ không ngăn lần phát hiện sau. Website thủ công và VG_SITES không bị xóa theo API.
- VG_SITES cũ vẫn được nhập khi nâng cấp, tối đa 10 hostname. Tắt hoặc gỡ trên dashboard được giữ qua lần khởi động sau với cùng cấu hình. Bỏ một tên khỏi biến sẽ gỡ mục nguồn VG_SITES. Giới hạn danh sách dashboard là 256 tên miền. Các hostname trùng được gộp.
- Website đã bật được kiểm tra HTTPS HEAD / trên cổng 443 theo chu kỳ 5, 15, 30 phút, 1, 3, 6, 12 hoặc 24 giờ. Lịch có thể trễ khi chờ phản hồi. Hub không theo chuyển hướng. HTTP 200–399 được tính là đạt. Cảnh báo chứng chỉ còn dưới 15 ngày. CDN có thể che trạng thái máy gốc. Trang yêu cầu xác thực hay từ chối HEAD có thể báo lỗi. Tắt hoặc gỡ sẽ đóng sự cố HTTPS và TLS của tên miền. Muốn không có kiểm tra định kỳ, tắt tất cả website và giữ tự bật ở trạng thái tắt.

Tham khảo [Webhook](https://coolify.io/docs/core/notifications/channels/webhook/payload-reference), [quyền API](https://coolify.io/docs/api/permissions) và [tên miền theo máy](https://coolify.io/docs/api/endpoints/servers/get-domains-by-server-uuid).

## Thiết lập 3.4 trên Coolify

Oracle giữ **một Compose** gồm hai service Hub và Agent. Mỗi máy phụ chỉ cần một Agent. Cập nhật Oracle trước hai máy phụ. Khi muốn nâng từng bước, đổi riêng image Hub trước, triển khai, rồi đổi Agent. Hai vai trò cần thư mục /state riêng. Giữ nguyên cấu hình cũ nếu chỉ dùng SSH, Fail2ban và journal.

Vào **VPS → Cấu hình giám sát** trên dashboard để sao chép lệnh cài, volume tùy chọn và lệnh đo. Chạy lệnh trên host Ubuntu qua SSH. Không cần tải mã nguồn. Trạng thái trong Chi tiết là các bộ theo dõi Agent ghi nhận khi gửi sự kiện gần nhất, có thể chưa đủ khi vừa khởi động. Không có heartbeat hay yêu cầu riêng để làm mới trạng thái. Docker hiển thị sau khi nhận một bản ghi từ dịch vụ đọc Docker.

- Dịch vụ Docker Events trên host chạy bằng root và dùng Docker CLI. Xem trước lệnh trong dashboard. Khi thay unit khác nội dung, lệnh giữ bản cũ cùng đuôi .bak-thời-gian. Cài sau khi Agent đã đọc journal. Dịch vụ đọc danh sách container một lần khi khởi động, sau đó chờ sự kiện. Agent báo khi cùng tên container có 3 sự kiện restart hoặc 3 lần thoát lỗi trong 5 phút, hạn chế lặp trong 5 phút. Deploy cũng có thể tạo cảnh báo. Container không có HEALTHCHECK cần đóng sự cố thủ công nếu không có tín hiệu phục hồi.
- Trên Agent, VG_LIMITS=90,90,85 bật lấy mẫu cục bộ mỗi phút. Swap và RAM container dùng ngưỡng RAM, inode dùng ngưỡng đĩa. Báo tăng đột biến nếu dung lượng đã dùng tăng ít nhất 5 điểm phần trăm trong tối đa 10 phút, tối đa một lần mỗi giờ mỗi ổ. Mức sử dụng swap cao có thể tồn tại sau khi RAM đã trống.
- Chỉ thêm các mount dưới đây vào volumes của Agent nếu cần và chấp nhận cho Agent đọc metadata tương ứng. Kiểm tra đường dẫn tồn tại trên host trước khi thêm. Không gắn Docker socket.

```yaml
      - /sys/fs/cgroup/system.slice:/host-cgroups:ro
      - /etc/systemd/system:/units:ro
```

Dòng đầu cần VG_LIMITS và Docker dùng cgroup v2 với systemd, dạng docker-<id>.scope. Dùng memory.current trừ inactive_file, chia cho giới hạn memory.max hoặc RAM host nếu không có giới hạn thấp hơn. Đây là ước tính. Nếu chưa biết tên ứng dụng, cảnh báo dùng 12 ký tự đầu của ID. Dòng sau so sánh danh sách tệp .service ở cấp đầu của /etc/systemd/system với mốc trước. Lần đầu chỉ tạo mốc. Không theo dõi toàn bộ tiến trình, nội dung unit hay thư mục con.

Các tin đang chờ được gom theo mức ưu tiên và giữ thứ tự trong từng mức, tối đa 32 sự kiện mỗi lần gửi tới Hub. Không chờ gom khi chỉ có một tin. Lệnh đo trong dashboard dùng docker stats --no-stream và du khi người quản trị yêu cầu. Bộ đếm mạng là tổng theo container, có thể gồm mạng nội bộ.

## Nâng lên 3.4

1. Giữ nguyên /state, tên máy, khóa và tên miền. Cập nhật dịch vụ hub trên Oracle với `ghcr.io/qdx05/vps-guard:main`. Kiểm tra `python3 /opt/guard/run.py doctor` trong Terminal của Hub.
2. Trong từng dịch vụ agent trên Oracle, quynhdx và dev-vm, thay riêng dòng image bằng `image: ghcr.io/qdx05/vps-guard:agent`. Không đổi VG_NODE hoặc VG_KEY. Pull và triển khai. Agent cũ vẫn dùng được. Với bản ghim, dùng tag `sha-<commit>` cho Hub và `agent-sha-<commit>` cho Agent.
3. Chạy doctor trên từng Agent. Mục VPS hiển thị phiên bản do Agent khai báo trong lần gửi sự kiện gần nhất. Yêu cầu doctor không tạo sự kiện. Bản mới chỉ hiện sau khi Hub nhận sự kiện, không dùng phiên bản này để xác thực.
4. Mở Nhật ký → Quốc gia truy cập. Chọn Nghi dò SSH để xem 5 quốc gia nhiều sự kiện nhất và danh sách đầy đủ. Bộ lọc quốc gia áp dụng cho nhật ký và CSV, không đổi tổng số thẻ ở Tổng quan. Chỉ thống kê khi mở bảng. Các địa chỉ không xác định quốc gia không đóng góp vào bảng xếp hạng.
5. Sau khi ghép Telegram, Hub lấy quốc gia đầu tiên xác định được từ đăng nhập SSH ngoài danh sách tin cậy làm mốc cho từng máy. Đăng nhập tiếp theo từ quốc gia chưa thấy trong 30 ngày được đánh dấu nếu có mốc còn hạn. Không suy đoán từ IP nội bộ, không dùng lịch sử trước khi nâng cấp. Hub gom tối đa 10 thông báo quét và chặn đang chờ cùng người nhận, không chờ gom và không gom đăng nhập.

## Theo dõi VPS và ứng dụng

Nâng Hub trước rồi nâng Agent. Hub cũ chưa hiểu sự kiện mới. Giữ nguyên khóa, tên máy và volume. Không bắt buộc thêm biến môi trường.

- Agent tự đọc journal Linux để báo một số lỗi OOM, I/O, hệ thống tệp và dịch vụ systemd. Kiểm tra log có `System journal OK`. Chỉ các mẫu lỗi nhận diện được trong journal mà Agent có quyền đọc mới tạo cảnh báo.
- Để nhận cảnh báo CPU, RAM, đĩa, thêm `VG_LIMITS=90,90,85` vào môi trường từng Agent. Đo cục bộ mỗi phút. Để trống nếu chỉ dùng sự kiện. Hub có tùy chọn kiểm tra HTTPS bằng VG_SITES mô tả bên dưới.
- Sau khi ghép Telegram, SSH ngoài danh sách tin cậy có thêm dấu hiệu IP, ASN, quốc gia, fingerprint mới so với lịch sử gần đây hoặc đăng nhập sau nhiều lần thất bại. Đây là lý do để kiểm tra thêm. Hàng đợi ưu tiên đăng nhập và sự cố trước tin quét. Khi đủ 5.000 bản ghi có thể mất tin.
- Để theo dõi thay đổi authorized_keys, chỉ gắn riêng tệp cần theo dõi dạng chỉ đọc vào /keys/tên-máy. Agent UID 65532 cần quyền đọc. Không gắn cả thư mục .ssh. Khi tệp bị thay bằng inode mới, tạo lại Agent để nhận mount mới.
- Bản đồ và thống kê IP, ASN sử dụng dữ liệu cục bộ. Lần đầu có thể lâu hơn để tạo bộ nhớ đệm. Biên giới giản lược từ Natural Earth qua world-atlas 2.0.2, giấy phép trong src/world.json. Vị trí IP chỉ là ước lượng.

### Theo dõi Docker trên từng VPS

Có thể dùng webhook Coolify cho các sự kiện Coolify hỗ trợ. Nếu cần theo dõi trực tiếp Docker, cài dịch vụ dưới đây trên từng máy Ubuntu dùng Docker hệ thống. Khi dùng cả hai nguồn có thể thấy hai thông báo cho cùng một sự cố.

Từ thư mục mã nguồn trên máy chủ, kiểm tra nội dung extras/vps-guard-events.service và đường dẫn /usr/bin/docker. Chạy ngoài container.

```bash
sudo install -m 0644 extras/vps-guard-events.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable vps-guard-events.service
sudo systemctl restart vps-guard-events.service
sudo systemctl status vps-guard-events.service --no-pager
sudo journalctl -u vps-guard-events.service -n 10 --no-pager
```

Dịch vụ chạy với quyền root trên host để đọc luồng docker events, ghi hành động, tên, ID và mã thoát vào journal. Agent không cần Docker socket. Khi chưa có sự kiện, journal có thể chưa có dòng VGDOCKER. Kiểm tra sau lần triển khai ứng dụng tiếp theo. Gỡ bằng cách chạy `sudo systemctl disable --now vps-guard-events.service`, xóa đúng tệp unit vừa cài rồi chạy `sudo systemctl daemon-reload`.

Agent báo thoát khác 0, OOM, restart và unhealthy. Trạng thái healthy sau lỗi giúp đóng sự cố. Cần có HEALTHCHECK phù hợp để Docker phát trạng thái sức khỏe. Triển khai có chủ đích cũng có thể tạo sự kiện. Có thể bỏ lỡ sự kiện khi dịch vụ đọc Docker ngừng chạy. VPS mất mạng, tắt hẳn hoặc ứng dụng treo im lặng cần phép kiểm tra từ bên ngoài để phát hiện.

### Tùy chọn lưu trữ Hub

- `VG_AUTO_BACKUP=1` bật sao lưu khi khởi động rồi mỗi 24 giờ, tối đa một bản mỗi ngày UTC. Giữ ba tệp /state/auto-YYYYMMDD.sqlite mới nhất. Mặc định tắt. Bản này chứa bí mật và nằm trên cùng ổ đĩa. Lưu riêng bản mã hóa ngoài VPS. Khi khôi phục, chép bản đã chọn vào thư mục mới với tên guard-backup.sqlite rồi làm theo hướng dẫn bên dưới.
- `VG_RETENTION_DAYS` đặt thời hạn nhật ký cảnh báo từ 1 đến 30 ngày, mặc định 30. Sự kiện đến muộn quá hạn sẽ bị bỏ qua. Không áp dụng cho mọi bảng hay bản sao lưu.

## Sao lưu và chuyển Hub

Tại Terminal Hub chạy `python3 /opt/guard/run.py backup`. SQLite tạo ảnh chụp nhất quán kể cả khi có WAL. File riêng tư `/state/guard-backup.sqlite` chứa khóa TOTP, dữ liệu đăng nhập, hàng chờ, liên kết Telegram và các quy tắc. Chuyển file sang nơi lưu trữ mã hóa, không gửi qua chat. Lệnh từ chối ghi đè nên cần chuyển bản cũ đi trước khi sao lưu tiếp. Lưu cấu hình môi trường Coolify riêng.

Khôi phục trên máy đích trước khi chạy Hub, trong một thư mục mới chỉ có guard-backup.sqlite và thuộc UID 65532. Dừng Hub cũ trước khi chuyển lưu lượng. Ví dụ trên máy đích với Docker đã tải đúng image.

```bash
sudo docker run --rm --network none -v /data/security-monitor/restore:/state ghcr.io/qdx05/vps-guard:main restore
```

Trỏ volume Hub mới tới thư mục đã khôi phục, dùng lại cấu hình môi trường, giữ tên miền cũ cho passkey. Kiểm tra doctor và đăng nhập. Bản cũ có thể khôi phục khóa đã thu hồi hoặc phát lại tin đang chờ, cần kiểm tra trước khi đưa vào sử dụng. Không chạy hai Hub đồng thời.

## Khu vực IP

Chỉ cần nâng Hub. Không cần thêm khóa API, biến môi trường hay volume. Hub tra cứu IPv4 và IPv6 cục bộ khi xem nhật ký, chi tiết, CSV và tạo tin Telegram (bao gồm /ssh, /attack, /banned). Nhật ký cũ có thể xem ngay. Tin đã gửi hoặc đã xếp hàng giữ nguyên. IP đăng nhập trên Telegram vẫn được che theo dải mạng. Không gửi truy vấn GeoIP ra ngoài.

Dữ liệu [DB-IP City Lite và ASN Lite](https://db-ip.com/) theo [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), chuyển sang MMDB bởi [ip-location-db](https://github.com/sapics/ip-location-db), bản 2026-06 đóng gói trong image. Vị trí ước tính có thể là điểm ra VPN, proxy hoặc trung tâm dữ liệu. IP nội bộ chỉ có nhãn mạng. Không dùng vị trí để quyết định tin cậy SSH.

ASN là tổ chức quản lý mạng, có thể khác nhà cung cấp truy cập cuối. Tên quốc gia tiếng Việt dựa trên ICU/CLDR. Agent riêng không chứa MMDB, dashboard hoặc thư viện passkey. Hub mở dữ liệu khi cần, mỗi bộ đệm tối đa 2.048 mục.

Cập nhật ngoại tuyến độc lập với image bằng cách gắn thư mục riêng vào Hub ở chế độ chỉ đọc, ví dụ `/data/security-monitor/geo:/geo:ro`. Dùng các tệp từ cùng bộ ip-location-db với cấu trúc và tên `dbip-city-ipv4.mmdb`, `dbip-city-ipv6.mmdb`, `dbip-asn.mmdb`. Kiểm tra nguồn và checksum trước khi dùng. Đặt quyền đọc cho UID 65532. Thay tệp bằng cách đổi tên nguyên tử, không ghi đè tại chỗ lên tệp đang mở. Khởi động lại Hub rồi chạy doctor để xem nguồn và ngày tạo từng tệp. Thiếu tệp sẽ dùng bản tích hợp, tệp lỗi khi mở sẽ báo lỗi doctor và thử bản tích hợp. Không tải dữ liệu định kỳ.

## Bản 3.0.1

- Giữ nguyên cấu hình 3.0. Màn hình đổi khóa hiển thị đúng tên biến của từng mẫu Compose. Với Compose tự sửa, hãy đối chiếu biến được gán cho VG_KEY.
- Khi sao lưu volume, Hub xét cả kết quả tải lên. Cảnh báo chưa rõ kết quả sẽ không đóng sự cố. Nếu Coolify chỉ gửi mã backup khi phục hồi, cần kiểm tra và đóng thủ công vì thiếu thông tin ghép volume. Xem lại các bản sao lưu đã chạy trước khi nâng cấp vì bản vá chỉ xử lý sự kiện mới.
- Sai định dạng VG_LIMITS hoặc VG_SITES chỉ tắt phần đo tương ứng. Xem log Agent hoặc Hub, sửa biến rồi triển khai lại. Nếu đọc tài nguyên tạm thời thất bại, Agent sẽ thử lại ở mẫu kế tiếp.

## Nâng từ 2.2

Giữ nguyên khóa, volume, tên máy và cổng. Kéo image mới cho Oracle trước rồi hai Agent. Không bắt buộc đổi biến. Xem quy trình sao lưu và kiểm tra bên dưới. Với Compose cũ, chỉ thêm các dòng tùy chọn VG_LIMITS và VG_SITES từ mẫu nếu muốn bật. Dùng Hub 3.0 trước khi bật các cảnh báo mới trên Agent.

### Thêm máy

1. Trên Ubuntu kiểm tra nhóm bằng lệnh `getent group systemd-journal`. Lấy số sau dấu hai chấm thứ hai. Kiểm tra /var/log/journal có journal trên đĩa, Fail2ban ghi /var/log/fail2ban.log và nhóm adm là 4.
2. Đăng nhập → VPS → Thêm VPS. Điền tên riêng, mô tả và GID. Xác nhận bằng mật khẩu quản trị và mã Authenticator mới nếu có 2FA. Hỗ trợ tối đa 256 tên gồm cả 3 máy gốc và các tên đã thu hồi.
3. Tạo Docker Compose Empty trên đúng máy trong Coolify. Dán Compose và lưu hai biến VG_KEY, VG_HUB từ màn hình xác nhận. Khóa chỉ hiện lần này. Không chia sẻ ảnh màn hình. Mỗi máy có thư mục Agent riêng. Deploy rồi chạy `python3 /opt/guard/run.py doctor` trong Terminal của Agent. Hub không cần build hay deploy lại.
4. Trong mục VPS, Đổi khóa hoặc Thu hồi có hiệu lực ngay. Agent bị thu hồi vẫn thử lại khi có tin chờ, hãy dừng Agent nếu ngừng sử dụng. Cấp lại cho đúng máy, không tái dùng tên máy khác vì lịch sử và quy tắc SSH được giữ theo tên. Khi đổi khóa của máy gốc, cập nhật cả biến tương ứng trong Coolify để đồng bộ cấu hình trước khi redeploy. Hub ưu tiên trạng thái trong SQLite, kể cả khi đã thu hồi. Khôi phục DB cũ hoặc quay lại 2.2 có thể kích hoạt lại khóa cũ và làm mất quyền của máy mới.

### Sự cố ứng dụng

1. Trong Ứng dụng → Tạo URL, xác nhận rồi sao chép URL bí mật. Trong Coolify → Notifications → Webhook, dán URL, bật thông báo, chọn sự kiện phù hợp, lưu và gửi thử. Mở lại Ứng dụng hoặc nhấn Làm mới. [Hướng dẫn Coolify](https://coolify.io/docs/core/notifications/channels/webhook/setup).
2. Bật cả lỗi và thành công cho triển khai, thay đổi trạng thái, khởi động lại, sao lưu, tác vụ và kết nối máy chủ nếu phiên bản Coolify có hỗ trợ. Kiểm tra Telegram → Gửi tin thử. Dùng /apps xem tối đa 8 sự cố mở mới nhất. Chỉ kiểm tra được các sự kiện Coolify gửi. Hub ngừng hoạt động sẽ không tự báo được. Không dùng mốc sự kiện cuối để kết luận dịch vụ còn hoạt động.
3. URL webhook là bí mật dùng qua HTTPS, có thể xuất hiện trong access log proxy. Hạn chế quyền xem log, che đường dẫn /coolify/ và đổi URL khi nghi lộ. Hub chỉ lưu bản băm bí mật. Không ghi nguyên payload, output, message hay URL triển khai. Tên tài nguyên có thể xuất hiện trên Telegram. Webhook này dùng URL bí mật, không xác minh chữ ký payload.
4. Hub nhóm theo loại và định danh tài nguyên hoặc tên kèm ngữ cảnh. Tách bản preview khi có số PR. Đếm theo thời điểm nhận. Bỏ qua bản tin giống lần gần nhất trong 60 giây cùng nhóm. Cảnh báo một lần khi mở và khi nhận phục hồi tương ứng. Các lần tự khởi động lại là thông báo riêng. Nếu thiếu sự kiện phục hồi hoặc định danh không khớp, xác minh trong Coolify rồi đóng thủ công. Lịch sử hiện 100 sự kiện gần nhất trong 1.000 bản ghi, tối đa 356 sự cố ưu tiên đang mở. Không tự xóa sự cố đang mở.

### Tùy chọn, mặc định tắt

- Agent `VG_LIMITS=90,90,85` đặt phần trăm CPU, RAM, đĩa. Đọc /proc và filesystem chứa /logs, /state mỗi phút. Số đo phản ánh những gì container nhìn thấy. Báo sau hai mẫu liên tiếp đạt ngưỡng, báo phục hồi sau hai mẫu thấp hơn ngưỡng ít nhất 5 điểm. Không gửi chỉ số định kỳ. Xem trong Nhật ký và Telegram.
- Hub hỗ trợ VG_SITES và quản lý trong Ứng dụng → Website & SSL. Xem phần 3.5 ở đầu tài liệu.
- Thử cục bộ bằng `python3 -B -m unittest discover -s tests`. Các test dùng dữ liệu giả, máy chủ HTTP loopback và mô phỏng website. Khi triển khai thật, kiểm tra thêm lời gọi webhook và nhận Telegram.

## Face ID và passkey

Mở đúng tên miền VG_DOMAIN qua HTTPS trên Safari. Sau khi đăng nhập bằng mật khẩu (kèm mã khi 2FA đã bật), chọn Bảo mật → Thêm passkey. Đặt tên, xác nhận bằng mật khẩu và mã Authenticator mới nếu dùng 2FA, sau đó lưu passkey theo hướng dẫn của thiết bị. Đăng xuất rồi chọn Đăng nhập bằng Face ID / Passkey. Nên kiểm tra đăng nhập dự phòng trước khi rời máy.

- Passkey là phương thức đăng nhập riêng thay cho mật khẩu và mã TOTP. Thiết bị phải xác minh người dùng. iOS có thể dùng Face ID hoặc mật mã thiết bị. Dữ liệu sinh trắc học không được gửi về máy chủ.
- Mỗi passkey có thể đồng bộ tới nhiều thiết bị. Thu hồi một passkey sẽ vô hiệu hóa các bản đồng bộ của khóa đó trên Hub và kết thúc mọi phiên. Việc đổi VG_PASSWORD không thu hồi passkey. Khi mất thiết bị, thu hồi các passkey liên quan trong Bảo mật và kiểm tra các thiết bị đã đồng bộ.
- Có thể lưu tối đa 10 passkey. Liên kết theo tên miền. Đổi tên miền có thể cần tạo lại. Mã khôi phục dùng cho phương thức mật khẩu + 2FA. Phiên khôi phục không được sửa passkey.
- Cập nhật trước hết trên Oracle. Agent không nhập thư viện WebAuthn khi chạy. Không cần biến mới hoặc cổng mới. Favicon và biểu tượng iOS phục vụ từ chính Hub.

## Gửi sự kiện sau khi gián đoạn

Agent 2.1.1 gửi ngay khi có sự kiện. Nếu hàng đợi đã có nhiều bản ghi, mỗi yêu cầu có tối đa 32 sự kiện và 32 KiB. Không chờ gom thêm. Quy tắc xác thực áp dụng cho từng sự kiện. Hub ghi cả nhóm trong một giao dịch và khử trùng theo máy và ID. Khi không nhận đúng phản hồi BATCH-OK, Agent giữ nhóm để thử lại. Khi Hub cũ hoặc proxy trả 400 hay 413 cho nhóm, Agent chuyển sang gửi từng sự kiện tới khi khởi động lại. Hub vẫn hỗ trợ Agent cũ. Tốc độ gửi Telegram không thay đổi.

Thứ tự nâng cấp khuyến nghị là Oracle rồi hai máy phụ. Không có biến mới. Bản ghi vượt thời hạn lưu 30 ngày hoặc đi trước giờ Hub quá 5 phút vẫn bị Hub bỏ qua theo quy tắc cũ. Kiểm tra đồng hồ nếu có cảnh báo Ignored alert outside time window.

## Kiểm tra theo yêu cầu

Nâng Hub Oracle trước, sau đó kéo cùng phiên bản cho các Agent. Giữ nguyên biến môi trường và volume của 2.0. Không cần thêm cổng hoặc cấu hình healthcheck định kỳ.

- GET hoặc HEAD /health trả HTTP 200 khi Hub phản hồi. GET hoặc HEAD /ready kiểm tra thêm khả năng đọc bảng queue và alerts của SQLite. HTTP 503 khi không đọc được hoặc không lấy được khóa trong 250 ms. Hai đường dẫn chỉ trả trạng thái chung. Không xác nhận trạng thái từng Agent, khả năng ghi đĩa hoặc kết nối Telegram.
- Trong Terminal container chạy `python3 /opt/guard/run.py queue` để xem số bản ghi đang chờ, cách ly và đã loại khi đầy. Không gửi yêu cầu mạng.
- Chạy `python3 /opt/guard/run.py doctor` để xem các số liệu trên và kiểm tra thêm. Trên Hub, lệnh gọi /ready qua localhost. Trên Agent, lệnh kiểm tra quyền đọc file journal và Fail2ban, rồi gửi một yêu cầu xác thực tới POST /ingest. Hub 2.1 kiểm tra khóa, tên máy và SQLite, không ghi sự kiện hoặc gửi Telegram. Hub 2.0 chưa hỗ trợ yêu cầu thử này. Mã thoát 0 khi đạt và 1 khi có lỗi. Kiểm tra thành công không xóa bản ghi bị cách ly.
- Agent khai báo User-Agent VPS-Guard-Agent/3.7.0 kèm URL dự án. Với HTTP 403, Hub:auth nghĩa là Hub không nhận được khóa hợp lệ, Hub:node nghĩa là tên máy không khớp khóa. Với source unconfirmed, đối chiếu CF-Ray trong Cloudflare Security Events nếu có. Có Ray ID chưa khẳng định Cloudflare chặn. User-Agent chỉ để định danh ứng dụng, không dùng làm bằng chứng xác thực.
- Agent chuyển bản ghi sai tên máy, sai định dạng sự kiện hoặc JSON hỏng sang bảng quarantine trong cùng giao dịch SQLite trước khi gửi bản ghi kế tiếp. Không tự sửa nguồn gốc, không gửi lại hay tự xóa các bản ghi này. Giữ thư mục dữ liệu riêng cho từng máy. Khi có bản ghi bị cách ly, đối chiếu cấu hình và lịch sử triển khai. Các lỗi HTTP vẫn giữ nguyên bản ghi để thử lại. Khi hàng chờ vượt 5.000 mục, giới hạn cũ vẫn áp dụng.

## Nâng cấp từ bản đang chạy

1. Ghi lại digest hoặc tag của bản đang chạy và lưu bản sao an toàn của cấu hình Coolify. Sao lưu SQLite của từng container bằng SQLite Backup API hoặc dừng dịch vụ trong khoảng bảo trì rồi chép cả thư mục dữ liệu, kể cả WAL. Cất bản sao ở nơi riêng tư vì có dữ liệu SSH, webhook và khóa TOTP nếu bật. Không xóa volume khi deploy.
2. Trên Oracle, VG_PASSWORD cần ít nhất 24 ký tự và khác khóa máy. VG_LOCAL, VG_QDX, VG_DEV phải khác nhau, mỗi khóa tối thiểu 32 ký tự. Nếu các giá trị đã đạt yêu cầu, giữ nguyên. Kiểm tra VG_DOMAIN=guard.vmmo.tech, không có giao thức, đường dẫn hoặc cổng. Giao diện dùng HTTPS tại đúng tên miền này. Nếu đã đổi domain, nhập tên miền thực tế. Tránh bật bộ sửa JavaScript Cloudflare trên tên miền này vì trang dùng CSP theo hash.
3. Chọn lần chạy Publish VPS Guard trên nhánh main đã hoàn thành cả bước kiểm tra manifest cho ARM64 và AMD64. Kiểm tra SHA commit trước khi đổi phiên bản trên Coolify.
4. Trong Coolify dùng ghcr.io/qdx05/vps-guard:sha-<SHA commit 40 ký tự vừa build> hoặc kéo lại :main. Với bản ghim, dùng SHA đầy đủ của commit main mà Actions thực sự build.
5. Giữ Compose và Environment Variables sẵn có nếu dùng ngưỡng mặc định. Nâng Oracle (Hub + Agent) trước. Kiểm tra Hub listening on 9187, SSH journal OK, Fail2ban log OK. Mở https://guard.vmmo.tech, dùng mật khẩu VG_PASSWORD và để trống mã khi chưa bật 2FA. Phiên Basic Auth cũ không còn dùng. Nếu chưa thấy trang mới, kiểm tra tag image và cache proxy.
6. Xem lịch sử, vào Telegram → Gửi tin thử, mở một phiên SSH mới từ nguồn chưa thêm vào danh sách. Kiểm tra cả thời gian và tên máy. Sau đó cập nhật quynhdx và dev-vm. Nếu chỉ cần chỉnh ngưỡng thì thêm hai dòng environment cho Agent như trong compose/*.yaml. Agent cũ và mới dùng cùng định dạng /ingest.
7. Chỉ bật 2FA sau khi kiểm tra HTTPS và đồng hồ máy chủ. Giữ quyền truy cập Coolify và console để khôi phục.

### Quay lại

Dùng image đã ghim trước đó và redeploy. Bản cũ không thực thi 2FA và quy tắc Hub mới, cần hạn chế truy cập Dashboard khi quay về bản cũ. Bản mới chỉ thêm bảng và chỉ mục. Nếu cần phục hồi nguyên trạng, dừng container, khôi phục bản sao trước nâng cấp vào đúng đường dẫn, đúng chủ sở hữu rồi khởi động lại. Khôi phục bản sao cũ sẽ làm mất các bản ghi phát sinh sau thời điểm sao lưu.

## Đăng nhập Coolify liên tục

Trên Oracle, có thể đối chiếu fingerprint của khóa Coolify bằng lệnh chỉ đọc sau. Phải kiểm tra khóa thật sự gắn với server trong Coolify và IP nguồn, không chỉ dựa vào tên root.

    sudo find /data/coolify/ssh/keys -type f -exec ssh-keygen -lf {} \; 2>/dev/null | awk '{print $1,$2,$NF}'

Vào Tin cậy → Xem đăng nhập SSH → Chi tiết → Tin cậy đăng nhập này. Đối chiếu máy, IP, user và toàn bộ fingerprint. Đặt tên, chọn 1, 7, 30 hoặc 90 ngày và nhập lại mật khẩu. Sau đó mở Coolify để xác nhận lần khớp tiếp theo ghi SSH tin cậy, không gửi Telegram. Quy tắc không sửa quyền SSH và không hợp thức hóa các lần đăng nhập trước. Có thể thu hồi bất cứ lúc nào. Nếu cùng một khóa bị đánh cắp và được dùng từ đúng máy nguồn, quy tắc không phân biệt được người dùng.

- Quy tắc trên Hub có hiệu lực với bản ghi gửi tới Hub. Oracle gửi qua mạng Docker nội bộ. Máy phụ vẫn cần gửi bản ghi đăng nhập qua HTTPS để Hub xác định quy tắc.
- Muốn lọc ngay tại nguồn, sao chép chuỗi user@IP@SHA256:... bên dưới quy tắc vào VG_TRUST của Agent trong Coolify. Dùng dấu phẩy cho nhiều chuỗi. Redeploy Agent. Cách này không gửi các lần khớp lên Hub. Quy tắc cục bộ không đồng bộ với Dashboard, không tự hết hạn, thu hồi bằng cách gỡ khỏi VG_TRUST và redeploy. Không dùng cả hai cách nếu muốn chỉ quản lý bằng Dashboard.
- Tối đa 1.000 đăng nhập đã lọc tại nguồn nằm trong local_log ở Agent. Để xem 10 dòng gần nhất chạy trong Terminal container Agent. Dữ liệu chứa IP và fingerprint, không đăng công khai.

    python3 -c 'import sqlite3; print(sqlite3.connect("file:/state/alerts.sqlite?mode=ro",uri=True).execute("select t, identity from local_log order by rowid desc limit 10").fetchall())'

## Bảo mật và vận hành

- Bảo mật → Thiết lập 2FA. Nhập thủ công khóa Base32 vào Authenticator bằng chế độ theo thời gian, SHA-1, 6 chữ số, 30 giây. Xác nhận bằng mã hiện tại. Lưu mã khôi phục duy nhất trong trình quản lý mật khẩu. Trang kết thúc mọi phiên. Chờ mã tiếp theo trước khi đăng nhập lại. Không gửi seed, OTP hoặc mã khôi phục cho bất kỳ ai.
- Khi mất điện thoại, đăng nhập bằng VG_PASSWORD và mã khôi phục thay OTP. Trong phiên khôi phục, tắt và bật lại 2FA ngay để tạo secret và mã khôi phục mới. Nếu không còn cả hai phương án, cần quản trị viên có quyền truy cập hệ thống phục hồi an toàn. Không có mã mặc định.
- Phiên hết hạn sau 30 phút không gửi yêu cầu hoặc tối đa 8 giờ. Hub khởi động lại sẽ kết thúc các phiên. Tối đa 6 phiên. Giới hạn chung 10 lần thử sai trong 60 giây, có thể chặn nhầm người quản trị khi bị spam. Nên giới hạn tần suất /login tại proxy. Giữ /ingest và /telegram cho Agent và Telegram khi cấu hình bộ lọc truy cập.
- Sau năm lần xác thực Dashboard thất bại trong một phút sẽ báo qua Telegram nếu đã ghép, tối đa một lần mỗi 15 phút. Trước khi áp dụng lịch theo loại, Hub lưu 500 thao tác quản trị và hiển thị 50 gần nhất. Chỉ có một tài khoản quản trị. SQLite chứa seed TOTP, cần bảo vệ thư mục và bản sao lưu.
- Telegram → Ghép bot riêng nếu chưa có liên kết. Mở liên kết, nhấn Start rồi kiểm tra. Link tồn tại 5 phút. Ngắt liên kết xóa người nhận và tin chờ trên Hub, không xóa webhook phía Telegram. Dùng BotFather để thu hồi token nếu bị lộ. Không chuyển bot đang dùng cho ứng dụng khác. Có thể tùy chỉnh scan/ban theo máy. Đăng nhập lạ và lỗi hệ thống vẫn được báo. Tin /ssh và đăng nhập mới chỉ chứa dải mạng và 6 ký tự đầu fingerprint. Tin cũ và tin đã xếp hàng không được sửa hồi tố.
- File CSV chứa thông tin đầy đủ, tối đa 1.000 kết quả mới nhất theo bộ lọc. Lưu ở nơi riêng tư. Thẻ tổng hợp áp dụng bộ lọc máy và thời gian. Nhật ký có thêm tìm kiếm, loại và trạng thái. Tổng sự kiện bao gồm SSH tin cậy được ghi tại Hub. Biểu đồ là số cảnh báo dò SSH, không phải số gói mạng hay số lần nhập mật khẩu.
- Agent đọc systemd journal và inotify, không heartbeat, không polling bot. Mặc định VG_SCAN_LIMIT=5 (2–100) và VG_SCAN_HOURS=6 (1–6) trên từng Agent. Đếm dòng log cùng IP trong cửa sổ thời gian và giới hạn lặp trong cùng khoảng thời gian. Hàng chờ tối đa 5.000 tin mỗi container. Quá giới hạn sẽ loại bản ghi cũ. Khi lỗi thử lại từ 5 giây đến 30 phút. Lỗi kéo dài có thể giữ hàng chờ. Hub báo số tin Telegram chờ, không thấy hàng chờ nội bộ Agent. Thời hạn lưu trên Hub theo phần Nhật ký 3.6.
- Bản này không xác nhận VPS online, không tự chặn IP, không mount docker.sock hoặc thư mục .ssh, không giám sát đầy đủ authorized_keys. Theo dõi /etc/passwd bị giới hạn khi host thay thế file bằng inode mới. Cần tạo lại Agent để cập nhật bind mount. Mount /var/log chỉ đọc nhưng cho phép xem nhiều log, chỉ sử dụng image đã kiểm tra. Thiết lập không thay thế kiểm toán bảo mật máy chủ.

## Cài mới và kiểm thử

Dockerfile và .dockerignore đặt ngay tại gốc. Workflow dành cho qdx05/vps-guard trên main, build linux/arm64 và linux/amd64. Với Coolify Docker Compose Empty dùng compose/oracle.yaml, compose/quynhdx.yaml và compose/dev-vm.yaml. Các file compose.*.yaml ở gốc chỉ dành cho build từ repo kèm Dockerfile. Hub gắn domain https://guard.vmmo.tech:9187 trong Coolify, truy cập HTTPS chuẩn không kèm cổng. Agent không cần domain. Giữ các đường dẫn /data/security-monitor/push-lite/hub và /data/security-monitor/push-lite/agent. Không dùng một thư mục chung cho hai vai trò.

Oracle cần VG_PASSWORD, VG_LOCAL, VG_QDX, VG_DEV là 4 giá trị riêng (chạy openssl rand -hex 32 bốn lần tại máy riêng), VG_TOKEN của Telegram và VG_DOMAIN. Hai máy phụ dùng VG_HUB=https://guard.vmmo.tech và đúng VG_QDX hoặc VG_DEV tương ứng. Không đặt token Telegram trên Agent. GID journal 101 cho Oracle và 999 cho hai máy phụ theo lần kiểm tra trước. Kiểm tra lại nếu cài lại Ubuntu.

Kiểm thử từ gốc repo bằng python3 -B -m unittest discover -s tests -v. API quản trị cũ dùng Basic Auth đã thay bằng POST /api cùng cookie phiên trên HTTPS và X-Guard. Tích hợp tự viết cần cập nhật. Không có thư viện frontend hoặc cơ sở dữ liệu bên ngoài. Agent xử lý tối đa 64 dòng journal đang có trong một giao dịch, ghi sự kiện và vị trí đọc cùng lúc. Không chờ đủ 64 dòng. Hub dùng chỉ mục theo máy, loại và thời gian. API nén gzip phản hồi lớn khi trình duyệt hỗ trợ.
