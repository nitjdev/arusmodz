# ARUS STORE – bản sửa bảo mật (Firebase Spark + GitHub)

Bản này giữ nguyên bố cục/giao diện của `shop (1).html`, nhưng chuyển các thao tác nhạy cảm sang API Node.js riêng. Firebase Authentication và Firestore vẫn ở dự án Spark `biodashboard-5b443`; không dùng Cloud Functions và không cần Blaze.

## Cấu trúc

- `index.html` – website ARUS STORE đã chỉnh sửa.
- `firestore.rules` – Firestore Security Rules mới. Phải thay Rules cũ trước khi mở lại website.
- `backend/server.js` – API: mua bằng ví, tạo đơn chuyển khoản, giữ kho, giao tài khoản, SePay webhook, nạp thẻ thủ công, quản trị số dư/đơn hàng, backup/restore.
- `backend/scripts/set-admin.js` – gán custom claim `admin: true` cho tài khoản quản trị đầu tiên.
- `render.yaml` – cấu hình deploy API lên Render từ GitHub.

> GitHub lưu mã nguồn và GitHub Pages có thể phục vụ HTML tĩnh. GitHub Pages không chạy tiến trình Node.js và không nhận webhook server-side. Vì vậy API cần một máy chủ Node.js riêng. Gói này dùng Render làm ví dụ; Firebase vẫn ở Spark.

## 1. Cập nhật Firestore Rules trước tiên

1. Mở Firebase Console → dự án `biodashboard-5b443` → Firestore Database → Rules.
2. Sao lưu Rules cũ vào một file riêng.
3. Dán toàn bộ nội dung `firestore.rules` trong gói này rồi nhấn Publish.
4. Không để lại Rules kiểu `.read: true` / `.write: true`.
5. Firebase Console → Authentication → Sign-in method: bật Email/Password và Google nếu bạn dùng đăng nhập Google.
6. Authentication → Settings → Authorized domains: thêm domain GitHub Pages của website.

Lưu ý: sau khi publish, các thao tác đơn hàng/nạp tiền/kho bí mật chỉ chạy được khi API đã deploy. Đây là hành vi bảo mật chủ ý.

## 2. Tạo tài khoản dịch vụ Firebase Admin

1. Firebase Console → Project settings → Service accounts.
2. Tạo private key JSON cho Firebase Admin SDK.
3. Giữ file JSON trên máy cá nhân; **không tải lên GitHub, không nhúng vào HTML**.
4. Dùng nguyên nội dung JSON để đặt biến môi trường `FIREBASE_SERVICE_ACCOUNT` trên Render.

## 3. Đưa mã nguồn lên GitHub

1. Tạo repository mới, ví dụ `arus-store`.
2. Tải toàn bộ nội dung thư mục này lên repository, giữ `index.html` ở thư mục gốc.
3. Không commit file service-account JSON hoặc `.env`.
4. Vào Settings → Pages → Deploy from a branch → chọn `main` và `/ (root)`.
5. Chờ GitHub Pages cấp URL website.

## 4. Deploy API Node.js từ GitHub lên Render

1. Tạo tài khoản Render và chọn New → Blueprint (hoặc Web Service).
2. Kết nối repository `arus-store`; nếu dùng Blueprint, Render đọc `render.yaml`.
3. Tạo các Environment Variables sau trong Render:

| Biến | Giá trị |
|---|---|
| `FIREBASE_SERVICE_ACCOUNT` | Toàn bộ JSON service account ở bước 2, một dòng JSON |
| `FIREBASE_PROJECT_ID` | `biodashboard-5b443` |
| `SEPAY_WEBHOOK_SECRET` | Secret Key HMAC lấy khi tạo webhook SePay; không chia sẻ/commit |
| `SEPAY_API_KEY` | Chỉ dùng nếu chọn chế độ API Key thay vì HMAC |
| `BANK_ACCOUNT` | Số tài khoản nhận tiền, phải trùng cấu hình ngân hàng trong Admin → Thanh toán |
| `ADMIN_UID` | Firebase Authentication UID của tài khoản Admin đầu tiên |
| `ALLOWED_ORIGINS` | Origin GitHub Pages, ví dụ `https://ten-github.github.io` (không thêm đường dẫn repo) |

4. Deploy service. Khi hoàn tất, Render cấp URL dạng `https://arus-store-api.onrender.com`.
5. Mở `https://URL-API/health`; cần nhận JSON có `ok: true`.

### Gán quyền Admin lần đầu

Trên máy Windows, cài Node.js 20+, mở terminal trong thư mục `backend`, chạy:

```powershell
npm install
$env:FIREBASE_SERVICE_ACCOUNT = Get-Content "C:\duong-dan\service-account.json" -Raw
$env:ADMIN_UID = "UID_TAI_KHOAN_ADMIN"
npm run set-admin
```

Lấy UID tại Firebase Console → Authentication → Users. Sau khi chạy thành công, đăng xuất rồi đăng nhập lại website để làm mới token. Không chia sẻ file JSON hoặc UID nhạy cảm công khai.

## 5. Gắn URL API vào HTML

Mở `index.html`, tìm dòng:

```js
const API_BASE_URL = "https://YOUR-ARUS-API.onrender.com";
```

Thay bằng URL Render thật, ví dụ:

```js
const API_BASE_URL = "https://arus-store-api.onrender.com";
```

Lưu file và tải lại lên GitHub. Không đặt `SEPAY_API_KEY` hay service account vào HTML.

## 6. Cấu hình SePay

1. Mở SePay → Webhooks → Thêm webhook.
2. URL nhận webhook: `https://URL-API/webhooks/sepay`.
3. Chọn sự kiện tiền vào và đúng tài khoản ngân hàng.
4. Chọn định dạng gửi JSON và xác thực **HMAC-SHA256** (khuyến nghị).
5. Tạo/copy Secret Key và lưu ngay vào biến `SEPAY_WEBHOOK_SECRET` trên Render. Không đặt secret trong HTML hoặc GitHub.
6. Tắt tùy chọn bỏ qua giao dịch không có mã thanh toán nếu cấu hình đó làm mất nội dung chuyển khoản; backend đối chiếu mã `ORD...` / `TOP...` trong nội dung gốc.
7. Gửi thử webhook. Test gửi thử có thể dùng ID giả; chỉ giao dịch thực có ID khác 0 mới được xử lý.
8. Thực hiện một giao dịch nhỏ thật để xác minh webhook và kiểm tra Delivery Logs.

Webhook xác minh chữ ký HMAC-SHA256 trên raw body và timestamp (±5 phút), sau đó chỉ cộng ví khi mã TOP đúng, số tiền khớp và tài khoản nhận khớp. Đơn hàng chỉ giao khi mã ORD đúng, số tiền khớp và còn kho. Mỗi SePay transaction ID chỉ được xử lý một lần.

## 7. Quy tắc vận hành quan trọng

- Đơn chuyển khoản giữ một sản phẩm trong 30 phút. Đơn hết hạn được giải phóng khi API nhận request tiếp theo hoặc `/health` được gọi.
- Nếu khách trả tiền sau khi đơn hết hạn hoặc không còn kho, đơn chuyển `paid_unfulfilled`; Admin cần xử lý hoàn ngân hàng thủ công.
- Hoàn đơn mua bằng ví sẽ cộng lại ví trong một giao dịch Firestore nguyên tử. Hoàn đơn chuyển khoản không tự chuyển tiền ra ngân hàng; Admin phải chuyển khoản ngoài hệ thống rồi nhập mã tham chiếu để xác nhận.
- Thẻ cào là đối soát thủ công. PIN/seri được lưu trong collection riêng, không nằm trong danh sách topups mà khách hàng đọc được; sau khi duyệt/từ chối, dữ liệu thẻ được xóa.
- Backup chứa thông tin người dùng, dữ liệu kho, mật khẩu tài khoản game và mã thẻ đang chờ xử lý. Lưu file backup ở nơi riêng tư. Backup Firestore không sao lưu tài khoản Firebase Authentication hoặc custom claims.
- Render Free có thể ngủ sau 15 phút không có request và mất khoảng một phút để khởi động lại. Phù hợp thử nghiệm, không nên dùng làm hạ tầng thanh toán shop đang hoạt động thật. Muốn webhook ổn định cần máy chủ luôn bật; vẫn không cần Firebase Blaze.

## Kiểm thử trước khi bán thật

- [ ] Firebase Rules đã Publish và không còn public write.
- [ ] API `/health` trả `ok: true`.
- [ ] Admin đăng nhập thấy được trang quản trị; user thường không thể tự nâng quyền.
- [ ] User A không đọc được đơn/topup của User B.
- [ ] User thường không đọc collection `secrets` hoặc `cardSecrets`.
- [ ] Mua ví trừ số dư và lấy đúng một tài khoản; nhấn mua đồng thời không thể bán trùng.
- [ ] Đơn ngân hàng giữ kho; hủy/hết hạn giải phóng giữ kho.
- [ ] SePay giao dịch đúng mã + đúng số tiền chỉ xử lý một lần.
- [ ] Sai số tiền, sai tài khoản, giao dịch tiền ra, ID webhook lặp đều không cộng tiền/giao acc.
- [ ] Backup và restore đã được thử trên dữ liệu test trước khi dùng dữ liệu thật.

## Giới hạn cần biết

Bản này không tích hợp cổng nạp thẻ tự động của nhà mạng; thẻ cào vẫn là quy trình Admin đối soát thủ công. GitHub không tự chạy backend; Render là dịch vụ máy chủ ví dụ ngoài Firebase. Không có xác thực ngân hàng nào được tuyên bố thành công chỉ vì QR đã tạo.
