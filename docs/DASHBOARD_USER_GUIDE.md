# Hướng dẫn quy trình sử dụng Dashboard

Tài liệu này hướng dẫn quy trình từ lúc upload log đến khi đọc kết quả Rule và ML. Để cài thư viện và mở ứng dụng, xem [Hướng dẫn cài đặt và chạy Dashboard](DASHBOARD_RUN_GUIDE.md).

## 1. Mở Dashboard và tải log

1. Chạy Dashboard theo hướng dẫn cài đặt.
2. Trong sidebar, chọn **Upload original CSV logs** và chọn CSV log gốc.
3. Chờ Dashboard xử lý. Màn hình báo Rule hoàn tất khi phân tích Rule thành công. Nếu ML không sẵn sàng, ứng dụng hiện thông báo riêng và vẫn để xem các kết quả Rule.

Dùng file CSV gốc có các cột `id`, `Timestamp`, `Agent_name`, `User`, `Activity`, `Action`. Không dùng `Anomaly` làm đầu vào dự đoán; đây là nhãn tham khảo tùy chọn.

## 2. Chọn model và threshold

Trong sidebar:

- **ML model** chọn Logistic Regression, Random Forest hoặc Random Forest Behavioral.
- **Anomaly threshold** điều chỉnh ngưỡng từ 0 đến 1. Khi `anomaly_score >= threshold`, ML gán dự đoán `Anomaly`; thấp hơn ngưỡng được gán `Normal`.

Model mặc định là Random Forest Behavioral. Mỗi model có threshold mặc định riêng trong `reports/ml/model_thresholds.json`. Khi chuyển model, threshold của model đó được nạp lại làm giá trị ban đầu. Ngưỡng chỉ ảnh hưởng phân loại ML; không đổi Rule alert, event groups hay Severity.

## 3. Đọc từng tab

### Overview

Xem tổng số Events, Rule alerts và Event groups; biểu đồ phân bố Activity và thời gian các bước xử lý. Đây là phần tổng quan cho file hiện được tải lên.

### Events

Mỗi dòng là một event. Các cột kết quả giúp đối chiếu `Rule Alert`, `Severity`, `ML Prediction` và `Anomaly Score` với thông tin nguồn.

Có thể lọc theo:

- **Comparison filter:** All Events, ML Anomaly Only, Rule Alerts Only, Both Rule and ML, ML Only, Rule Only, Neither hoặc Not Evaluated.
- **Activity**, **User**, **Host / Agent**.
- **Include events with missing usernames when filtering by User:** thêm các dòng thiếu User vào kết quả lọc User.

Các bộ lọc chỉ thu hẹp bảng đang xem. Rule và ML đã chạy trên toàn bộ tập event upload. Bảng hiển thị tối đa 1.000 dòng đầu tiên phù hợp.

### Alerts

Xem danh sách alert do Rule tạo. Chọn **View alert evidence** để xem từng rule match, lý do phát hiện, lý do Severity và evidence của event. Nếu có nhiều rule khớp cùng một event, chi tiết hiển thị từng rule trong cùng alert event.

Nếu hiện “Detection completed successfully with no matching alerts”, Rule pipeline đã chạy nhưng không rule nào khớp theo cấu hình hiện tại. Điều đó không chứng minh rằng toàn bộ log là an toàn.

### Timeline

Chọn một nhóm trong **Event groups** để xem các event theo thời gian cùng thông tin cảnh báo. Timeline được dựng từ file đang upload; nhóm không được xem là lịch sử tích lũy qua nhiều lần chạy.

### ML evaluation

Tab này ghi model và threshold đang dùng, tổng event được đánh giá, Rule alerts, ML anomalies và các nhóm đối chiếu:

| Nhóm | Ý nghĩa |
|---|---|
| Both | Rule alert và ML cùng gắn cờ event |
| Rule Only | Rule gắn cờ, ML không gắn cờ |
| ML Only | ML gắn cờ, Rule không gắn cờ |
| Neither | Cả Rule và ML đều không gắn cờ |
| Not Evaluated | Event không có kết quả ML; không được tính vào bốn nhóm trên |

Có thể lọc bảng theo nhóm và tìm event bằng `source_row_id`. Chọn dòng trong **Inspect event** để xem chi tiết event. `source_row_id` giúp nhận diện đúng bản ghi nguồn, kể cả khi `id` của CSV bị trùng.

## 4. Cách hiểu kết quả

- ML là dự đoán theo model và threshold đang chọn; `Anomaly Score` là xác suất class 1 của model, không phải mức Severity.
- Rule alert là kết quả điều kiện Rule. `Reason` và `Evidence` cho biết dữ liệu nào làm Rule khớp.
- Severity là mức ưu tiên prototype theo policy Rule, không phải xác nhận sự kiện gây thiệt hại hoặc tấn công thành công.
- `ML Only` và `Rule Only` cho biết hai nhánh khác nhau về kết quả; cần kiểm tra event và evidence trước khi kết luận.
- `Not Evaluated` có thể xuất hiện khi thiếu artifact/model hoặc ML gặp lỗi dữ liệu. Không gộp trạng thái này vào `Normal`.
- Severity, Rule alerts và grouping được tính độc lập với lựa chọn model/threshold.

## 5. Quy trình rà soát gợi ý

1. Xem số liệu tổng quan tại Overview.
2. Tại Events, chọn **Rule Only** và **ML Only** để tìm các điểm khác nhau giữa hai nhánh.
3. Chọn event quan tâm và ghi lại `source_row_id`.
4. Nếu event có Rule alert, mở Alerts và xem reason/evidence tương ứng.
5. Nếu cần ngữ cảnh theo thời gian, tìm event group liên quan trong Timeline.
6. Đối chiếu lại log nguồn và ngữ cảnh vận hành trước khi quyết định cách xử lý.

Dashboard hỗ trợ rà soát dữ liệu; các nhóm đối chiếu và mức Severity không thay thế bước xác minh của người phụ trách.

## 6. Tham khảo

- [Báo cáo triển khai và tích hợp Dashboard](DASHBOARD_IMPLEMENTATION_REPORT.md)
- [Hướng dẫn cài đặt và chạy Dashboard](DASHBOARD_RUN_GUIDE.md)
- [Alert schema v1.0](ALERT_SCHEMA_V1.md)
- [Severity policy](SEVERITY_POLICY.md)
