# Báo cáo triển khai và tích hợp Dashboard

**Dự án:** AI Security Log Analyzer  
**Ngày lập:** 30/11/2026  
**Phạm vi:** Dashboard Streamlit, luồng upload CSV, Rule pipeline và tích hợp ML

## 1. Tóm tắt

Dashboard cho phép tải lên CSV log gốc, chuẩn hóa sự kiện, chạy Rule pipeline và ML trên cùng tập sự kiện, sau đó xem kết quả trong các màn Overview, Events, Alerts, Timeline và ML evaluation. Rule và ML là hai nhánh phân tích riêng. ML cung cấp nhãn dự đoán và điểm anomaly; kết quả đó không làm thay đổi Rule alert, grouping hoặc Severity.

Mã giao diện nằm trong `dashboard/app.py` và `dashboard/views.py`. Các bước xử lý upload, chọn ngưỡng, kiểm tra kết quả và ghép đầu ra nằm trong `dashboard/service.py`. Entry point chạy ứng dụng là `dashboard/app.py`.

## 2. Sơ đồ xử lý

```text
CSV gốc
  └─ load_logs: giữ raw, kiểm tra schema, tạo source_row_id
      └─ normalize: chuẩn hóa trường và Timestamp
          ├─ Rule pipeline: rules → correlation → severity → alert v1.0
          └─ ML inference: feature → predict_proba → threshold
                └─ ghép Rule và ML bằng source_row_id
                    └─ các tab Dashboard
```

Hàm `dashboard.service.run_upload_pipeline()` nhận đường dẫn hoặc upload nhị phân, gọi loader, normalizer và `detection.pipeline.run_detection_pipeline()`. Kết quả gồm `detected_logs`, `atomic_alerts`, `alerts`, `alert_table`, `groups`, `report`; Dashboard service bổ sung `normalized_logs` để nhánh ML sử dụng đầy đủ lịch sử sự kiện.

## 3. Hợp đồng dữ liệu

### CSV đầu vào

Loader yêu cầu các cột sau:

| Cột | Yêu cầu |
|---|---|
| `id` | Bắt buộc, không được rỗng |
| `Timestamp` | Bắt buộc; cần giá trị hợp lệ để ML chạy |
| `Agent_name` | Bắt buộc, không được rỗng |
| `User` | Cột bắt buộc; giá trị trống được phép và được giữ là thiếu |
| `Activity` | Bắt buộc, không được rỗng |
| `Action` | Bắt buộc, không được rỗng |

Các rule đang bật còn cần `Command`, `Path` và `Url` tương ứng với điều kiện của rule. Nếu thiếu cột mà một rule đang bật cần, Rule pipeline báo lỗi thay vì âm thầm bỏ qua rule đó. Các trường raw như `Full_log`, `Description`, `Content` được giữ nếu có. `Anomaly` và `Level` không được dùng làm feature inference; `Anomaly` chỉ là nhãn tham khảo tùy chọn.

### Định danh sự kiện

Loader tạo `source_row_id` theo định dạng:

```text
<SHA-256 của toàn bộ byte CSV>:<record_index tối thiểu 8 chữ số>
```

`record_index` bắt đầu từ 0 sau header và đếm bản ghi CSV, không đếm dòng vật lý. Khóa được tạo trước khi sắp xếp và dùng để ghép kết quả giữa các nhánh. Dashboard không ghép theo DataFrame index hoặc `id` nguồn.

### Rule, alert và Severity

- Rule chạy trên bản chuẩn hóa; correlation mặc định dùng cửa sổ 900 giây và tách nhóm khi khoảng cách sự kiện vượt 300 giây.
- Alert event được gộp theo `source_row_id`, giữ schema alert v1.0.
- Severity được tính theo policy Rule như mức ưu tiên rà soát. ML không được truyền vào logic Severity và không thay đổi `severity`, `severity_reason`, Rule alert hay schema alert.
- Nhóm `Both`, `Rule Only`, `ML Only`, `Neither` là kết quả đối chiếu hai bộ phát hiện, không phải nhãn đúng/sai đã được xác minh.

## 4. Tích hợp Machine Learning

Dashboard hiện hỗ trợ ba model:

| Tên hiển thị | Artifact | Threshold mặc định trong cấu hình |
|---|---|---:|
| Logistic Regression | `logistic_regression.joblib` | 0.4125239661 |
| Random Forest | `random_forest.joblib` | 0.54 |
| Random Forest Behavioral | `random_forest_behavioral.joblib` | 0.18 |

Ngưỡng được đọc từ `reports/ml/model_thresholds.json`. Nếu giá trị bị thiếu, không hợp lệ hoặc không đọc được cấu hình, giao diện báo và dùng fallback `0.52`. Người dùng có thể chọn threshold từ 0 đến 1. ML lấy xác suất class 1; sự kiện được gán `Anomaly` khi `anomaly_score >= threshold`, còn lại là `Normal`.

Inference chạy trên toàn bộ sự kiện đã chuẩn hóa trước các bộ lọc hiển thị. Dashboard loại `Anomaly` và `Level` khỏi đầu vào inference. Kết quả ML được kiểm tra số dòng, khóa nguồn, nhãn 0/1 và score trong khoảng 0–1 trước khi ghép một-một với Rule results.

Nếu artifact/model không có hoặc Timestamp không hợp lệ, Dashboard báo lỗi ML và đánh dấu sự kiện là `Not Evaluated`; các màn hình Rule vẫn dùng được. `Not Evaluated` không có nghĩa là `Normal`.

## 5. Chức năng giao diện

| Tab | Nội dung |
|---|---|
| Overview | Tổng số event, Rule alerts, event groups, phân bố Activity và thời gian từng bước |
| Events | Bảng sự kiện kèm Rule Alert, Severity, ML Prediction, Anomaly Score; lọc theo nhóm so sánh, Activity, User và Host/Agent |
| Alerts | Danh sách alert và chi tiết rule match, reason, severity reason, evidence |
| Timeline | Các sự kiện theo nhóm được chọn trong file upload |
| ML evaluation | Model/threshold, số event đã đánh giá, các nhóm đối chiếu và tra cứu event theo `source_row_id` |

Các bộ lọc Events chỉ thay đổi những dòng đang hiển thị. Không chạy lại inference trên một phần dữ liệu đã lọc.

## 6. Cache và trạng thái lỗi

Rule pipeline được cache theo byte CSV và hash cấu hình Rule/Severity. ML có cache riêng theo dữ liệu, model, threshold và phiên bản artifact. Việc đổi model hoặc threshold vì vậy không làm thay đổi kết quả Rule. Timeline cũng được cache riêng theo file, nhóm và cấu hình liên quan.

Giao diện xử lý riêng trường hợp chưa upload, CSV không hợp lệ, không có alert và lỗi ML. Lỗi ở nhánh ML không được biến thành nhãn `Normal` và không làm mất các kết quả Rule đã chạy thành công.

## 7. Triển khai và phụ thuộc

- Runtime được ghi nhận trong kiểm chứng: Python 3.12.8, Streamlit 1.61.1, pandas 3.0.5, scikit-learn 1.9.1.
- Dependency được ghim trong `requirements.txt`.
- Model artifact đặt tại `models/artifacts/`. Thư mục này được Git ignore, nên khi clone repository cần nhận các artifact từ gói bàn giao model để bật ML.
- Dataset trong `data/raw/` cũng được Git ignore. Có thể tải CSV gốc trực tiếp lên giao diện; không cần đặt file vào thư mục này để dùng Dashboard.
- Hướng dẫn cài đặt, chạy và xử lý sự cố nằm trong [Hướng dẫn cài đặt và chạy](DASHBOARD_RUN_GUIDE.md).

## 8. Kết quả kiểm chứng được ghi nhận

Theo [báo cáo kiểm chứng Dashboard](testing/FINAL_DASHBOARD_VERIFICATION.md), bộ dữ liệu thực 72.250 bản ghi được xử lý với 72.250 `source_row_id` hợp lệ, duy nhất. Ba model đã chạy inference và được kiểm tra threshold. Báo cáo cũng ghi nhận kiểm chứng Rule/ML comparison, tính bất biến của Rule alerts, event groups và Severity khi thay model/threshold, cùng kiểm tra upload và các màn hình Dashboard.

Kết quả test được lưu trong tài liệu kiểm chứng: **196 unittest đạt**; **231 pytest đạt và 106 subtests đạt**, không có failed/error. Tài liệu [PIPELINE_API](PIPELINE_API.md) có ghi chú hai cảnh báo `UnknownMarkWarning` từ marker `full_dataset` trong lần chạy được mô tả ở đó.

Đây là bằng chứng của lần kiểm chứng đã ghi lại, không phải cam kết benchmark cho mọi thiết bị hoặc mọi bộ log. Severity là mức ưu tiên prototype, không xác nhận tác động bảo mật thực tế. Dữ liệu streaming, trạng thái giữa các lần upload, late-arrival và timezone nguồn chưa thuộc phạm vi tích hợp hiện tại.

## 9. Tài liệu liên quan

- [Hướng dẫn cài đặt và chạy Dashboard](DASHBOARD_RUN_GUIDE.md)
- [Hướng dẫn quy trình sử dụng Dashboard](DASHBOARD_USER_GUIDE.md)
- [Pipeline API](PIPELINE_API.md)
- [Alert schema v1.0](ALERT_SCHEMA_V1.md)
- [Severity policy](SEVERITY_POLICY.md)
- [Thống nhất kỹ thuật tích hợp ML Dashboard](../THONG_NHAT_KY_THUAT_TICH_HOP_ML_DASHBOARD.md)
