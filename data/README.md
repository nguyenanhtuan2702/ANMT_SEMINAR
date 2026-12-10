# Dữ liệu
Đặt file `logs_SPEDIA_annotated_en.csv` đã tải vào `data/raw/` để dùng cục bộ.
Upload CSV trên giao diện có thể chọn từ bất kỳ thư mục nào.
`raw/` giữ bản gốc cục bộ và được bỏ qua bởi Git. `processed/` chứa bundle
chuẩn hóa cùng schema, manifest, kết quả rule/correlation và tài liệu dữ liệu.
Không sửa đè dataset gốc. Tài liệu mô tả dataset nằm trong `docs/`.

Bundle trong `processed/` là snapshot tĩnh 1.301 alert sau điều chỉnh Rule
Task 5. Báo cáo `reports/rule_detection/rule_engine_validation.json` ghi
baseline Task 4 trước điều chỉnh: 1.661 alert. Cấu hình hiện hành nằm trong
`detection/rules.json`. Dashboard chạy cấu hình này trên CSV upload trong bộ
nhớ, không đọc các bảng kết quả tĩnh trong bundle.
