# Rice-Field-Learning
https://rice-field-learning.vercel.app/
# Bảo vệ website Rice Field Tâm Linh

## Đã áp dụng trong workspace

- `robots.txt`: yêu cầu crawler tuân thủ (bao gồm crawler AI phổ biến) không quét trang. Tệp này **không cưỡng chế được** bot cố tình phớt lờ; `Disallow: /` cũng đồng nghĩa website không hướng tới được lập chỉ mục bởi công cụ tìm kiếm tuân thủ robots.
- Cổng JavaScript ở `secure_server.py`: truy cập thẳng bằng HTTP hoặc chỉ đổi User-Agent thành Chrome sẽ nhận trang kiểm tra thay vì nội dung ứng dụng. Trình duyệt thông thường tự chạy kiểm tra, nhận cookie HttpOnly 6 giờ rồi tải trang; không hiện CAPTCHA. Server còn giới hạn 120 yêu cầu/phút theo địa chỉ kết nối.
- `index.html`: thêm chỉ thị `noindex` và thông báo rõ dữ liệu hồ sơ/tiến độ nằm trong trình duyệt hiện tại.
- `_headers`: cấu hình header cho nền tảng static host hỗ trợ định dạng này, như Cloudflare Pages/Netlify. Chính sách CSP được nới cho inline JS/CSS vì ứng dụng hiện là một tệp HTML; đây là lớp giảm rủi ro, chưa phải CSP nghiêm ngặt chống mọi XSS.
- `secure_server.py`: máy chủ preview bằng thư viện chuẩn Python, chỉ phục vụ `/`, `/index.html`, `/robots.txt`; thêm CSP, `nosniff`, `no-referrer`, chặn các HTTP method ghi dữ liệu và từ chối liệt kê thư mục. Trang chính có kiểm tra JavaScript tự động ở lần vào đầu; khi hợp lệ server cấp cookie HttpOnly 6 giờ. Giới hạn 120 yêu cầu/phút theo địa chỉ kết nối. Preview hiện chạy bằng máy chủ này trên cổng 4173.

## Giới hạn thực tế hiện tại

Ứng dụng là website tĩnh, không thấy backend hoặc cơ sở dữ liệu máy chủ. Hồ sơ, ảnh, lịch sử và tiến độ ở localStorage trên thiết bị người dùng. Vì nội dung và JavaScript được tải xuống trình duyệt, người truy cập vẫn có thể xem/lưu nội dung công khai và bot có thể giả User-Agent, bỏ qua robots.txt hoặc dùng trình duyệt tự động. Không có biện pháp front-end nào bảo đảm ngăn tuyệt đối việc đọc/sao chép nội dung công khai. Không đưa API key, mật khẩu hay dữ liệu cá nhân cần giữ bí mật vào HTML/JavaScript.

## Bật Bot Protection cho tên miền Vercel

Tôi chưa thể bật thay bạn: Vercel connector hiện không liệt kê dự án hoặc deployment cho tài khoản được kết nối, và connector không có thao tác cấu hình Firewall. Trong Vercel Dashboard, vào đúng project đang gắn với `rice-field-learning.vercel.app` → **Firewall → Rules**:

1. Trong **Bot Management**, đặt **Bot Protection = Challenge** để Vercel kiểm tra lưu lượng không giống trình duyệt. Chọn **Review Changes → Publish**; thay đổi chưa có hiệu lực trước khi publish.
2. Trong phần **AI Bots**, đặt **AI Crawlers = Deny** và **AI Assistants = Deny** nếu muốn chặn cả bot thu thập dữ liệu lẫn trợ lý AI tải trang theo yêu cầu người dùng. Sau đó **Review Changes → Publish**.
3. Kiểm tra Firewall events/traffic sau khi bật; nếu người dùng hợp lệ bị challenge, hãy điều chỉnh rule hoặc thêm bypass hẹp cho nguồn tin cậy. `Deny` AI Assistants có nghĩa là các trợ lý AI không thể lấy trang để trả lời thay người dùng.

Vercel nêu Bot Protection và AI Bots managed rulesets có trên mọi plan; Bot Protection có chế độ challenge, còn hai nhóm AI có chế độ deny. Chúng chỉ chặn theo phát hiện/phân loại của Vercel, không bảo đảm bắt được mọi crawler tinh vi. Không đặt CDN proxy khác trước deployment nếu dựa vào Bot Protection của Vercel vì proxy làm giảm độ chính xác nhận diện.

## Việc cần làm khi triển khai lên hosting thật

1. Đặt `robots.txt` ở thư mục gốc và cấu hình các header trong `_headers` ở hosting/CDN có hỗ trợ. Kiểm tra header trả về từ tên miền thật; file `_headers` không tự cấu hình được mọi nhà cung cấp.
2. Bật HTTPS và DNS proxy/CDN. Bật bộ quy tắc WAF được quản lý; dùng challenge/rate-limit có chọn lọc cho lưu lượng bị đánh giá bất thường, không chặn mọi người chỉ vì User-Agent hoặc địa chỉ IP dùng chung. Theo dõi false positive để người dùng hợp lệ không bị khóa.
3. Với ứng dụng tĩnh hiện tại, không có endpoint đăng nhập, API hay database để áp rate limit riêng. Nếu sau này thêm API, đặt xác thực và giới hạn tốc độ tại backend/API gateway; chỉ cho phép các thao tác cần thiết và kiểm tra quyền cho từng bản ghi.
4. Nếu nội dung cần giữ riêng tư, chuyển nó ra khỏi gói static công khai; phân phối từ backend sau khi xác thực/ủy quyền. Dữ liệu trong localStorage không phải kho bí mật và không tự đồng bộ an toàn giữa các thiết bị.
5. Sau khi thêm backend hoặc thư viện bên thứ ba, rà soát CSP theo tài nguyên thật và giảm dần `'unsafe-inline'` bằng nonce/hash hoặc chuyển mã inline thành tệp script/style phù hợp. Không bật CSP nghiêm ngặt trước khi kiểm thử luồng học, lưu tiến độ, avatar và các trải nghiệm tương tác.
6. Kiểm tra định kỳ log và cập nhật host/CDN; tránh ghi token, dữ liệu cá nhân hoặc query string nhạy cảm vào log.

## Kiểm tra đã chạy

Máy chủ preview trả trang kiểm tra JS cho yêu cầu đầu tiên; proof hợp lệ nhận cookie và tải ứng dụng, proof sai bị từ chối; `/robots.txt` vẫn đọc được, tệp khác trả 404, `HEAD` bị từ chối. JavaScript gate chỉ làm khó các công cụ tải HTTP không chạy JS; trình duyệt tự động/headless vẫn có thể giải challenge. Đây chỉ là kiểm tra preview trong workspace, không chứng minh cấu hình tên miền/hosting sản xuất.

Để chống bot headless hoặc crawler chủ động giả lập cả trình duyệt, cần bật bot management/WAF ở edge. Vercel connector đã được kết nối nhưng không trả về project/deployment nào cho tài khoản hiện tại; danh sách team bị từ chối quyền, nên trạng thái Firewall trên production chưa được kiểm chứng và chưa có thay đổi nào được publish. Cần cấp kết nối đúng tài khoản/team hoặc bật theo hướng dẫn trên Dashboard ở trên.
