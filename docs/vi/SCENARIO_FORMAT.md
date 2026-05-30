[English](../en/SCENARIO_FORMAT.md) | **Tiếng Việt**

# Định dạng kịch bản FutureScope

Kịch bản là các tệp YAML nằm trong thư mục `scenarios/`. Mỗi tệp được nạp và xác thực theo một model pydantic nghiêm ngặt (`src/futurescope/scenarios/schema.py`). Tài liệu này là tài liệu tham khảo có thẩm quyền để viết và mở rộng thư viện kịch bản.

> **Kịch bản so với dữ liệu:** một *kịch bản* là **mẫu bạn săn tìm** (quy tắc — các bước, thời gian, thứ tự, zone), không phải sự kiện thực. Các sự kiện được so khớp với kịch bản chính là nhật ký của bạn (hoặc các fixture `sample_data/*.jsonl`, vốn theo [schema dữ liệu](DATA_MODEL.md)). Để xem giải thích dễ hiểu về sự khác biệt, hãy xem [EXPLAINER.md](EXPLAINER.md).

---

## Schema đầy đủ

```yaml
scenario_metadata:
  scenario_id: "SCEN-2026-NNN"      # duy nhất, kiểu chuỗi
  name: "Tên dễ đọc"
  description: "Mô tả cuộc tấn công một đoạn"
  severity: "LOW | MEDIUM | HIGH | CRITICAL"
  mitre_mappings:                    # yêu cầu ≥ 1
    - { tactic: "TA0006", technique: "T1003" }

spatial_constraints:
  applicable_zones:                  # yêu cầu ≥ 1
    - "DMZ | Internal_Server | User_Endpoint | Cloud_SaaS | Active_Directory"
  critical_assets_only: false        # bool; true = chỉ các máy chủ có criticality CRITICAL
  required_log_sources:              # mang tính thông tin, không được áp dụng tại thời điểm khớp
    - "Windows_Sysmon"
    - "EDR_Telemetry"

attack_sequence_flow:
  steps:                             # yêu cầu ≥ 1; step_id phải liên tục từ 1..N
    - step_id: 1
      name: "Tên bước"
      matching_criteria:             # xem phần Matching Criteria
        Node_Type: "Process"
        ProcessName: "evil.exe"
    - step_id: 2
      name: "Bước tiếp theo"
      temporal_link:                 # bắt buộc khi step_id > 1
        previous_step: 1            # phải bằng step_id - 1
        link_scope: same_host       # same_host | cross_host | any  (mặc định: same_host)
        min_time_delta_seconds: 0
        max_time_delta_seconds: 60
      matching_criteria:
        Node_Type: "Process"
        TargetProcess: "lsass.exe"

actionable_hunting_outputs:
  validation_queries:                # yêu cầu ≥ 1
    - engine: "KQL"
      query: "DeviceProcessEvents | where FileName == 'evil.exe'"
    - engine: "Sigma"
      query_path: "queries/sigma/my_rule.yaml"  # thay thế cho query nội tuyến
```

---

## Matching Criteria

`matching_criteria` của mỗi bước **phải** bao gồm `Node_Type` (`"Process"` hoặc `"File"`).

### Các key của node Process (`Node_Type: Process`)

| Criterion key      | Thuộc tính node        | Ghi chú                            |
|--------------------|------------------------|------------------------------------|
| `ProcessName`      | `name`                 | Tên tệp của image process          |
| `ProcessPath`      | `path`                 | Đường dẫn image đầy đủ            |
| `CommandLine`      | `command_line`         | Command line đầy đủ               |
| `ParentProcessName`| `parent_process_name`  | Tên image của tiến trình cha       |
| `IntegrityLevel`   | `integrity_level`      | ví dụ: `High`, `System`           |
| `ProcessGuid`      | `id`                   | ID node đồ thị nội bộ             |

### Các key của node File (`Node_Type: File`)

| Criterion key        | Thuộc tính node        | Ghi chú                                  |
|----------------------|------------------------|------------------------------------------|
| `Extension`          | `extension`            | Viết thường, có tiền tố dấu chấm `.dll` |
| `IsSigned`           | `is_signed`            | `true` / `false`                         |
| `IsInjected`         | `is_injected`          | `true` / `false`                         |
| `ApiHookingDetected` | `api_hooking_detected` | `true` / `false`                         |
| `FileName`           | `name`                 | Tên tệp không có đường dẫn              |
| `Path`               | `path`                 | Đường dẫn tệp đầy đủ                   |
| `SignatureVendor`    | `signature_vendor`     | ví dụ: `Microsoft Windows`              |

### Các behavior key (thuộc tính edge — chỉ áp dụng cho các bước Process)

Các key này so khớp với các edge EXHIBITED trên một process (được tạo ra bởi các sự kiện `behavior` từ EDR):

| Criterion key      | Thuộc tính edge  | Logic so khớp                                              |
|--------------------|------------------|------------------------------------------------------------|
| `TargetProcess`    | `target`         | Khớp chính xác hoặc dùng toán tử (ví dụ: `lsass.exe`)    |
| `GrantedAccess`    | `granted_access` | Khớp chính xác hoặc dùng toán tử (ví dụ: `0x1410`)       |
| `Behavior_Markers` | `behavior`       | Danh sách — khớp nếu `behavior` của edge **nằm trong** danh sách |

Một bước được coi là *behavior step* khi bất kỳ key nào trong số `TargetProcess`, `GrantedAccess`, hoặc `Behavior_Markers` có mặt. Khi đó matcher sẽ tìm kiếm các edge EXHIBITED khớp thay vì các thuộc tính node.

---

## Dạng toán tử

Mỗi giá trị criterion có thể là một literal hoặc một dict toán tử:

| Dạng                        | Ví dụ                                     | Ngữ nghĩa                                  |
|-----------------------------|-------------------------------------------|--------------------------------------------|
| Literal chuỗi              | `"lsass.exe"`                             | `actual == value`                          |
| Literal bool / số           | `false`                                   | `actual == value`                          |
| `{regex: "pattern"}`        | `{regex: '^C:\\Users\\.*\\.exe$'}`        | `re.search(pattern, str(actual))`          |
| `{equals: value}`           | `{equals: false}`                         | `actual == value`                          |
| `{in: [v1, v2, ...]}`       | `{in: ["rundll32.exe", "regsvr32.exe"]}`  | `actual in [v1, v2, ...]`                  |
| `{exists: true/false}`      | `{exists: true}`                          | `(actual is not None) == exists`           |

---

## Các trường `temporal_link`

| Trường                    | Kiểu     | Mặc định    | Mô tả                                                                  |
|---------------------------|----------|-------------|------------------------------------------------------------------------|
| `previous_step`           | int      | bắt buộc    | Phải bằng `step_id - 1`                                               |
| `link_scope`              | enum     | `same_host` | Ràng buộc không gian giữa các phần tử khớp liên tiếp                  |
| `min_time_delta_seconds`  | int      | `0`         | Thời điểm sớm nhất bước hiện tại có thể xảy ra sau bước trước         |
| `max_time_delta_seconds`  | int      | bắt buộc    | Thời điểm muộn nhất bước hiện tại có thể xảy ra — vi phạm sẽ phá vỡ chuỗi |

### Các giá trị `link_scope`

| Giá trị       | Ý nghĩa                                                           |
|---------------|-------------------------------------------------------------------|
| `same_host`   | Cả hai phần tử phải nằm trên cùng máy chủ (mặc định)            |
| `cross_host`  | Các phần tử phải nằm trên các máy chủ *khác nhau* (di chuyển ngang) |
| `any`         | Không có ràng buộc về máy chủ                                    |

---

## Ví dụ thực tế

Kịch bản đánh cắp thông tin xác thực LSASS chuẩn (`scenarios/01_lsass_dump.yaml`, `SCEN-2026-001`) minh họa đầy đủ các tính năng:

```yaml
scenario_metadata:
  scenario_id: "SCEN-2026-001"
  name: "Credential Theft via Malicious DLL Injection and LSASS Access"
  severity: "CRITICAL"
  mitre_mappings:
    - { tactic: "TA0003", technique: "T1574" }
    - { tactic: "TA0006", technique: "T1003" }

spatial_constraints:
  applicable_zones: ["Internal_Server", "User_Endpoint"]
  critical_assets_only: false
  required_log_sources: ["Windows_Sysmon", "EDR_Telemetry"]

attack_sequence_flow:
  steps:
    - step_id: 1
      name: "Suspicious_Process_Spawn"
      matching_criteria:
        Node_Type: "Process"
        ProcessPath: { regex: '^C:\\Users\\.*\\AppData\\Local\\Temp\\.*\.exe$' }
        CommandLine: { regex: '.*-nop -w hidden.*' }

    - step_id: 2
      name: "Child_Process_From_Dropper"
      temporal_link: { previous_step: 1, link_scope: same_host, max_time_delta_seconds: 30 }
      matching_criteria:
        Node_Type: "Process"
        ProcessName: { in: ["rundll32.exe", "regsvr32.exe"] }

    - step_id: 3
      name: "Malicious_DLL_Load"
      temporal_link: { previous_step: 2, link_scope: same_host, max_time_delta_seconds: 60 }
      matching_criteria:
        Node_Type: "File"
        Extension: ".dll"
        IsSigned: false
        IsInjected: true

    - step_id: 4
      name: "API_Hooking"
      temporal_link: { previous_step: 3, link_scope: same_host, max_time_delta_seconds: 120 }
      matching_criteria:
        Node_Type: "File"
        ApiHookingDetected: true

    - step_id: 5
      name: "LSASS_Memory_Access"
      temporal_link: { previous_step: 4, link_scope: same_host, max_time_delta_seconds: 300 }
      matching_criteria:
        Node_Type: "Process"
        TargetProcess: "lsass.exe"
        GrantedAccess: "0x1410"

actionable_hunting_outputs:
  validation_queries:
    - engine: "KQL"
      query: "DeviceProcessEvents | where FileName in~ ('rundll32.exe','regsvr32.exe')"
    - engine: "Sigma"
      query: "title: LSASS Access\ndetection:\n  sel:\n    TargetImage|endswith: '\\lsass.exe'\n  condition: sel"
```

**Tính điểm:** Matcher tìm tiền tố hợp lệ dài nhất. Nếu chỉ quan sát thấy các bước 1–3 trong các cửa sổ thời gian của chúng, `proximity = 3/5 = 0.60`. Nếu cả 5 bước đều được quan sát, `proximity = 1.0`. Ngưỡng báo cáo mặc định là `0.30` (khớp ≥ 2 trong số 5 bước theo thứ tự).

---

## Cách thêm kịch bản mới

1. **Sao chép** một tệp hiện có: `cp scenarios/01_lsass_dump.yaml scenarios/11_my_scenario.yaml`
2. **Đặt một `scenario_id` duy nhất**: dùng định dạng `SCEN-YYYY-NNN` trong đó NNN là số tiếp theo.
3. **Định nghĩa các bước có thứ tự** với `matching_criteria` (bao gồm `Node_Type`) và `temporal_link` cho mỗi bước sau bước đầu tiên. Đảm bảo ID bước liên tục từ 1..N.
4. **Thêm ít nhất một ánh xạ MITRE** và một `validation_query`.
5. **Chạy** `uv run pytest tests/test_scenario_library.py` — trình nạp xác thực mọi tệp kịch bản theo model pydantic nghiêm ngặt. Sửa các lỗi được báo cáo.
6. **Xác minh** kịch bản mới kích hoạt trên dữ liệu mẫu đại diện bằng `make engine` hoặc `uv run pytest tests/test_acceptance.py`.
