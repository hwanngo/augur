[English](../en/API.md) | **Tiếng Việt**

# FutureScope — Tài liệu tham khảo REST API

FutureScope API là một ứng dụng FastAPI được định nghĩa trong `src/futurescope/api/app.py`. Ứng dụng lắng nghe trên cổng **8000** (mặc định) tại `http://127.0.0.1:8000` khi khởi động bằng `make demo` hoặc `uvicorn`.

Dashboard tĩnh (`src/futurescope/web/`) được phục vụ tại `/` thông qua một mount `StaticFiles` với `html=True`.

Liên quan: [ARCHITECTURE.vi.md](ARCHITECTURE.md) | [ENGINE.vi.md](ENGINE.md)

---

## Các endpoint

### `GET /api/health`

Kiểm tra trạng thái hoạt động. Trả về ngay lập tức mà không truy cập đồ thị hay engine.

**Phản hồi** `200 OK`

```json
{"status": "ok"}
```

**Ví dụ curl**

```bash
curl http://127.0.0.1:8000/api/health
```

---

### `GET /api/detections`

Chạy engine so khớp và tính điểm trên đồ thị trong bộ nhớ, sau đó trả về danh sách các phát hiện đã được xếp hạng. Đồ thị được xây dựng một lần khi ứng dụng khởi động; endpoint này chạy lại engine mỗi lần được gọi với ngưỡng được yêu cầu.

**Tham số truy vấn**

| Tham số | Kiểu | Mặc định | Mô tả |
|---------|------|----------|-------|
| `min_proximity` | float | `0.30` | Tỷ lệ proximity tối thiểu (0.0–1.0). Chỉ trả về các phát hiện có `proximity >= min_proximity`. |

**Phản hồi** `200 OK` — Mảng JSON gồm các đối tượng Detection, được xếp hạng theo proximity giảm dần → severity giảm dần → sự kiện khớp gần đây nhất trước.

**Các trường của đối tượng Detection** (các trường riêng tư bắt đầu bằng `_` được loại bỏ trước khi tuần tự hóa):

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `scenario_id` | string | ví dụ: `"SCEN-2026-001"` |
| `name` | string | Tên kịch bản |
| `severity` | string | `"LOW"`, `"MEDIUM"`, `"HIGH"`, hoặc `"CRITICAL"` |
| `proximity` | float | Tiền tố đã khớp / tổng số bước, làm tròn đến 4 chữ số thập phân. ví dụ: `1.0`, `0.75`, `0.6` |
| `matched_steps` | mảng MatchedStep | Các bước đã được thỏa mãn, theo thứ tự |
| `missing_steps` | mảng MissingStep | Các bước chưa được thỏa mãn |
| `affected_hosts` | mảng string | Tên máy chủ duy nhất đã được sắp xếp của các phần tử khớp |
| `affected_zones` | mảng string | Các giá trị zone duy nhất đã được sắp xếp của các phần tử khớp |
| `hunting_queries` | mảng HuntingQuery | Các truy vấn KQL và/hoặc Sigma từ kịch bản |

**Đối tượng MatchedStep**

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `step_id` | int | Số thứ tự bước (bắt đầu từ 1) |
| `name` | string | Tên bước từ tệp YAML kịch bản |
| `element_id` | string | ID node đồ thị hoặc ID hành vi tổng hợp |
| `host` | string hoặc null | Tên máy chủ của phần tử khớp |
| `timestamp` | string hoặc null | Dấu thời gian ISO-8601 của phần tử khớp |

**Đối tượng MissingStep**

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `step_id` | int | Số thứ tự bước |
| `name` | string | Tên bước |

**Đối tượng HuntingQuery**

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `engine` | string | `"KQL"` hoặc `"Sigma"` |
| `query` | string hoặc null | Nội dung truy vấn nội tuyến |
| `query_path` | string hoặc null | Đường dẫn đến tệp truy vấn (thay thế cho nội dung nội tuyến) |

**Ví dụ phản hồi** (từ `sample_data/acceptance/demo.jsonl` với ngưỡng mặc định):

```json
[
  {
    "scenario_id": "SCEN-2026-001",
    "name": "Credential Theft via Malicious DLL Injection and LSASS Access",
    "severity": "CRITICAL",
    "proximity": 1.0,
    "matched_steps": [
      {
        "step_id": 1,
        "name": "Suspicious_Process_Spawn",
        "element_id": "p1",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:00+00:00"
      },
      {
        "step_id": 2,
        "name": "Child_Process_From_Dropper",
        "element_id": "p2",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:10+00:00"
      },
      {
        "step_id": 3,
        "name": "Malicious_DLL_Load",
        "element_id": "p2|C:\\Users\\alice\\AppData\\Local\\Temp\\evil.dll|0",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:30+00:00"
      },
      {
        "step_id": 4,
        "name": "API_Hooking",
        "element_id": "p2|C:\\Users\\alice\\AppData\\Local\\Temp\\evil2.dll|1",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:01:00+00:00"
      },
      {
        "step_id": 5,
        "name": "LSASS_Memory_Access",
        "element_id": "p2|EXH|0",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:02:00+00:00"
      }
    ],
    "missing_steps": [],
    "affected_hosts": ["HR_User_PC"],
    "affected_zones": ["User_Endpoint"],
    "hunting_queries": [
      {
        "engine": "KQL",
        "query": "DeviceProcessEvents | where FileName in~ ('rundll32.exe','regsvr32.exe') ...",
        "query_path": null
      },
      {
        "engine": "Sigma",
        "query": "title: LSASS Access via Injected DLL\ndetection:\n  ...",
        "query_path": null
      }
    ]
  },
  {
    "scenario_id": "SCEN-2026-009",
    "name": "Ransomware Staging via Shadow Copy Deletion and Mass File Rename",
    "severity": "CRITICAL",
    "proximity": 0.75,
    "matched_steps": [
      {"step_id": 1, "name": "Shadow_Copy_Delete_Command", "element_id": "r1", "host": "File_Server_01", "timestamp": "2026-05-01T11:00:00+00:00"},
      {"step_id": 2, "name": "Shadow_Copy_Delete_Behavior", "element_id": "r1|EXH|0", "host": "File_Server_01", "timestamp": "2026-05-01T11:00:20+00:00"},
      {"step_id": 3, "name": "Mass_File_Rename", "element_id": "r1|EXH|1", "host": "File_Server_01", "timestamp": "2026-05-01T11:02:00+00:00"}
    ],
    "missing_steps": [
      {"step_id": 4, "name": "Ransom_Note_Drop"}
    ],
    "affected_hosts": ["File_Server_01"],
    "affected_zones": ["Internal_Server"],
    "hunting_queries": [
      {
        "engine": "KQL",
        "query": "DeviceProcessEvents | where FileName == 'vssadmin.exe' ...",
        "query_path": null
      }
    ]
  }
]
```

**Ví dụ curl**

```bash
# Ngưỡng mặc định (0.30)
curl "http://127.0.0.1:8000/api/detections"

# Hạ ngưỡng để xem các tín hiệu yếu
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.10"

# Chỉ các kết quả khớp có độ tin cậy cao
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.80"
```

---

### `GET /api/scenarios`

Trả về metadata của thư viện kịch bản đã nạp. Không chạy engine.

**Phản hồi** `200 OK` — Mảng JSON gồm các đối tượng tóm tắt kịch bản.

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `scenario_id` | string | ví dụ: `"SCEN-2026-001"` |
| `name` | string | Tên kịch bản |
| `severity` | string | `"LOW"`, `"MEDIUM"`, `"HIGH"`, hoặc `"CRITICAL"` |
| `steps` | int | Tổng số bước |
| `mitre` | mảng | Danh sách các đối tượng `{"tactic": "...", "technique": "..."}` |

**Ví dụ phản hồi** (một phần):

```json
[
  {
    "scenario_id": "SCEN-2026-001",
    "name": "Credential Theft via Malicious DLL Injection and LSASS Access",
    "severity": "CRITICAL",
    "steps": 5,
    "mitre": [
      {"tactic": "TA0003", "technique": "T1574"},
      {"tactic": "TA0006", "technique": "T1003"}
    ]
  },
  {
    "scenario_id": "SCEN-2026-009",
    "name": "Ransomware Staging via Shadow Copy Deletion and Mass File Rename",
    "severity": "CRITICAL",
    "steps": 4,
    "mitre": [
      {"tactic": "TA0040", "technique": "T1490"}
    ]
  }
]
```

**Ví dụ curl**

```bash
curl http://127.0.0.1:8000/api/scenarios
```

---

### `GET /api/topology`

Trả về topology tiêu chuẩn (các zone và tài sản). Không chạy engine.

**Phản hồi** `200 OK`

```json
{
  "zones": ["DMZ", "Internal_Server", "User_Endpoint", "Cloud_SaaS", "Active_Directory"],
  "assets": [
    {
      "hostname": "Web_Server_01",
      "zone": "DMZ",
      "criticality": "HIGH",
      "os": "Windows Server 2022",
      "ip": "10.0.1.10",
      "role": "public web server"
    }
  ]
}
```

**Ví dụ curl**

```bash
curl http://127.0.0.1:8000/api/topology
```

---

## Dashboard tĩnh

Dashboard vanilla-JS được phục vụ từ `src/futurescope/web/` thông qua mount `StaticFiles(html=True)` của FastAPI tại `/`. Khi truy cập `http://127.0.0.1:8000`, tệp `index.html` sẽ được nạp, tiếp đó nạp `app.js`.

`app.js` gọi `/api/detections?min_proximity=<slider_value>` khi tải trang và mỗi khi thanh trượt min-proximity thay đổi. Mỗi phát hiện được hiển thị dạng thẻ bao gồm:

- Huy hiệu severity và tên kịch bản
- Thanh proximity (dạng phần trăm)
- Danh sách bước có thể mở rộng (dấu kiểm xanh = đã khớp, vòng tròn xám = còn thiếu) kèm tên máy chủ và dấu thời gian cho từng bước
- Nút sao chép các truy vấn hunting KQL/Sigma

Không cần bước build, không cần bundler, không cần node_modules.

---

## Khởi động ứng dụng và đường dẫn log

`create_app(log_paths=None)` trong `api/app.py`:

- Nếu `log_paths` không được cung cấp, hàm đọc biến môi trường `FUTURESCOPE_LOGS`, mặc định là `"sample_data/acceptance/demo.jsonl"`.
- Đồ thị được xây dựng một lần khi khởi động (`build_backend(log_paths, topology)`). Các lần gọi `/api/detections` tiếp theo sẽ chạy lại engine trên cùng đồ thị đó.
- Để nạp các tệp log khác, khởi động lại server với `--logs` trên CLI hoặc đặt `FUTURESCOPE_LOGS`.

**Ví dụ: nạp tệp log tùy chỉnh**

```bash
uv run python -m futurescope.demo --logs /path/to/my_logs.jsonl
# hoặc chế độ không có giao diện:
uv run python -m futurescope.demo --logs /path/to/my_logs.jsonl --no-serve
```
