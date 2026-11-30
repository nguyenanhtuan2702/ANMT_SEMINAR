# Hướng dẫn cài đặt và chạy Dashboard

Tài liệu này dùng để chuẩn bị môi trường trên Windows, chạy Dashboard Streamlit và xử lý các lỗi thường gặp.

## 1. Chuẩn bị project

Clone project hoặc giải nén ZIP từ repository. Mở PowerShell tại thư mục gốc `ANMT_SEMINAR`, nơi có `README.md`, `dashboard/` và `requirements.txt`.

Kiểm tra Python 3.12:

```powershell
py -3.12 --version
```

## 2. Tạo môi trường và cài thư viện

Chạy các lệnh sau tại thư mục gốc project:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Các phiên bản thư viện chạy ứng dụng được ghim trong `requirements.txt`. Nếu môi trường `.venv` đã tồn tại và đã cài đúng dependencies, có thể chuyển thẳng tới bước chạy.

## 3. Chuẩn bị model để bật ML

Dashboard cần các artifact sau trong `models/artifacts/` để sử dụng đủ ba model:

```text
models/artifacts/logistic_regression.joblib
models/artifacts/random_forest.joblib
models/artifacts/random_forest_behavioral.joblib
```

Artifacts không được lưu trong Git. Khi clone project, cần lấy chúng từ gói bàn giao model của nhóm. Nếu chưa có artifact, vẫn có thể mở Dashboard và xem Rule; phần ML sẽ báo không có kết quả, sự kiện được đánh dấu `Not Evaluated`.

Threshold mặc định được đọc từ `reports/ml/model_thresholds.json`. Nếu cấu hình không đọc được hoặc mục threshold của model không hợp lệ, giao diện báo và dùng fallback `0.52`.

## 4. Chạy Dashboard

Từ thư mục gốc project:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Mở địa chỉ được in trong cửa sổ PowerShell, thường là `http://localhost:8501`. Giữ cửa sổ này mở trong lúc sử dụng. Để dừng ứng dụng, nhấn `Ctrl+C` tại cửa sổ PowerShell.

Nếu cổng mặc định đang được sử dụng:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.port 8502
```

Sau đó mở `http://localhost:8502`.

## 5. Chuẩn bị file CSV

Dashboard nhận **CSV log gốc**, không phải file kết quả đã có `source_row_id`, file normalized hoặc detected.

Các cột bắt buộc:

```text
id, Timestamp, Agent_name, User, Activity, Action
```

Các cột trong dòng header phải khớp tên. `User` được phép trống; các trường bắt buộc khác phải có giá trị ở từng bản ghi. Các rule đang bật cần thêm các cột tương ứng `Command`, `Path` và `Url`; giữ chúng trong CSV để pipeline có thể chạy các rule đó. `Anomaly` không bắt buộc và không được dùng để dự đoán ML.

Dashboard nhận Timestamp theo thời gian nguồn và không tự gán timezone. Timestamp sai định dạng vẫn được giữ trong log theo chính sách normalizer, nhưng ML không chạy được trên upload có Timestamp không hợp lệ.

File kiểm thử `data/raw/logs_SPEDIA_annotated_en.csv` là dữ liệu cục bộ; thư mục `data/raw/` bị Git ignore. Không cần chép file vào đó để chạy Dashboard: có thể chọn trực tiếp CSV từ máy tính trong giao diện.

## 6. Trình tự thao tác sau khi mở trang

1. Tại sidebar, chọn **Upload original CSV logs** và chọn CSV gốc.
2. Chờ ứng dụng tải, chuẩn hóa và chạy Rule; ML chạy nếu artifact đang có.
3. Chọn model tại **ML model** và điều chỉnh **Anomaly threshold** nếu cần.
4. Dùng các tab Overview, Events, Alerts, Timeline và ML evaluation để xem kết quả.

Hướng dẫn chi tiết cách đọc kết quả ở [Hướng dẫn sử dụng Dashboard](DASHBOARD_USER_GUIDE.md).

## 7. Xử lý lỗi thường gặp

| Tình huống | Cách xử lý |
|---|---|
| Thiếu cột bắt buộc hoặc tên header không khớp | Dùng CSV gốc và kiểm tra sáu cột bắt buộc ở mục 5 |
| Thiếu `Command`, `Path` hoặc `Url` | Bổ sung cột rule đang bật cần vào CSV; kiểm tra giá trị header chính xác |
| Không mở được `localhost:8501` | Xem địa chỉ in trong terminal; nếu port bận, chạy lại với `--server.port 8502` |
| Dashboard báo thiếu model/artifact | Đặt đúng file `.joblib` vào `models/artifacts/`; Rule vẫn có thể dùng khi chưa có ML |
| Threshold báo fallback | Kiểm tra `reports/ml/model_thresholds.json`, tên model và giá trị trong khoảng 0–1 |
| Có thông báo Timestamp không hợp lệ từ ML | Sửa timestamp trong CSV nguồn rồi tải file lên lại; các kết quả Rule có thể vẫn hiển thị |
| Một số dòng là `Not Evaluated` | Đây là sự kiện không có kết quả ML; không diễn giải chúng là `Normal` |
| Không thấy Rule alert | Có nghĩa là các Rule đang bật không khớp dữ liệu theo điều kiện hiện tại; không phải xác nhận log an toàn |

## 8. Chạy lại sau khi cập nhật code hoặc cấu hình

Nếu ứng dụng đang mở, dừng bằng `Ctrl+C`, sau đó chạy lại lệnh Streamlit ở mục 4. Thay đổi cấu hình Rule hoặc Severity sẽ được tính lại khi nội dung cấu hình đổi; thay đổi code Python cần khởi động lại tiến trình để tải lại module.
