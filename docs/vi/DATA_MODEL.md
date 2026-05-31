[English](../en/DATA_MODEL.md) | **Tiếng Việt**

# Augur — Mô Hình Dữ Liệu

Tài liệu này bao gồm schema sự kiện log thô (JSONL), biểu diễn nội bộ `NormalizedEvent`, các model node và cạnh đồ thị, các zone/asset/criticality của topology, và quy tắc dự phòng host không xác định.

> **Dữ liệu so với kịch bản:** tài liệu này mô tả **dữ liệu** — các *sự kiện* mà engine tìm kiếm qua (nhật ký thực của bạn, hoặc các tệp `sample_data/*.jsonl` ví dụ). Các *mẫu* nó săn tìm chính là **kịch bản** (xem [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md)). Để xem giải thích dễ hiểu về sự khác biệt, hãy xem [EXPLAINER.md](EXPLAINER.md).

Liên quan: [ARCHITECTURE.vi.md](ARCHITECTURE.md) | [ENGINE.vi.md](ENGINE.md)

---

## Sự Kiện Log Thô (JSONL)

Mỗi tệp log ở định dạng JSON Lines — một đối tượng JSON mỗi dòng, các dòng trống được bỏ qua. Dự án hỗ trợ ba loại sự kiện được phân biệt bởi trường `event_id`.

### Các trường chung (mọi sự kiện)

| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| `timestamp` | string (ISO-8601 UTC) | có | Thời gian sự kiện, ví dụ `"2026-05-01T10:00:00+00:00"` |
| `event_id` | int hoặc string | có | `1`, `7`, hoặc `"edr"` |
| `host` | string | có | Hostname của máy nguồn |
| `user` | string | không | Tên người dùng liên quan đến sự kiện |
| `zone` | string | không | Chỉ mang tính thông tin — bị bỏ qua khi đánh giá ràng buộc; topology là nguồn xác thực |

### EID 1 — Process Create

| Trường | Kiểu | Ghi chú |
|--------|------|---------|
| `process_guid` | string | Định danh tiến trình duy nhất (dùng làm id node đồ thị) |
| `process_name` | string | Tên tệp image (ví dụ `rundll32.exe`) |
| `process_path` | string | Đường dẫn thực thi đầy đủ |
| `command_line` | string | Command line đầy đủ |
| `parent_process_guid` | string | Guid tiến trình cha (tùy chọn) |
| `parent_process_name` | string | Tên tệp image tiến trình cha (tùy chọn) |
| `hashes` | dict | Ví dụ `{"sha256": "abc123..."}` |
| `integrity_level` | string | Ví dụ `High`, `System` |
| `user_sid` | string | Windows SID của người dùng đang chạy |

### EID 7 — Image Load (tải DLL)

| Trường | Kiểu | Ghi chú |
|--------|------|---------|
| `process_guid` | string | Guid của tiến trình đang tải DLL |
| `image_loaded` | string | Đường dẫn đầy đủ đến DLL được tải |
| `signed` | bool | Liệu DLL có được ký hay không |
| `signature_status` | string | Thông tin (không được ánh xạ vào đồ thị) |
| `signature_vendor` | string | Ví dụ `Microsoft Windows` |
| `is_injected` | bool | Liệu DLL có bị inject hay không (mặc định `false` nếu vắng mặt) |
| `api_hooking_detected` | bool | Liệu có phát hiện API hooking hay không (mặc định `false` nếu vắng mặt) |
| `hooked_functions` | list of string | Ví dụ `["NtReadVirtualMemory"]` (mặc định `[]` nếu vắng mặt) |

### Sự Kiện EDR Behavioral (`event_id: "edr"`)

| Trường | Kiểu | Ghi chú |
|--------|------|---------|
| `process_guid` | string | Guid của tiến trình đang biểu hiện hành vi |
| `behavior` | string | Thẻ hành vi, ví dụ `lsass_access`, `shadow_copy_delete`, `mass_file_rename`, `outbound_transfer`, `ransom_note_drop` |
| `target` | string | Mục tiêu của hành vi, ví dụ `lsass.exe` |
| `granted_access` | string | Access mask, ví dụ `0x1410` |
| `reason` | string | Giải thích dễ đọc |

---

## `NormalizedEvent` (`normalize/ecs.py`)

```python
@dataclass
class NormalizedEvent:
    timestamp: datetime           # parsed from ISO-8601; timezone-aware
    kind: str                     # "process_create" | "image_load" | "behavior"
    host: str                     # hostname, as-supplied
    event_id: object              # original event_id (int or str)
    user: str | None
    # process fields
    process_guid: str | None
    process_name: str | None
    process_path: str | None
    command_line: str | None
    parent_process_guid: str | None
    parent_process_name: str | None
    integrity_level: str | None
    user_sid: str | None
    hashes: dict                  # default {}
    # image load fields
    image_loaded: str | None
    extension: str | None         # computed by _ext(): lower-cased, dot-prefixed
    signed: bool | None
    signature_vendor: str | None
    is_injected: bool             # default False
    api_hooking_detected: bool    # default False
    hooked_functions: list        # default []
    # behavior fields
    behavior: str | None
    target: str | None
    granted_access: str | None
    reason: str | None
```

Các trường không có trong một loại sự kiện nhất định là `None` (hoặc rỗng đối với các collection). Trường `kind` được đặt bởi `_KIND_BY_EVENT = {1: "process_create", 7: "image_load", "edr": "behavior"}`. Các giá trị `event_id` không xác định ném `ValueError`.

`_ext(path)` chuẩn hóa các đường dẫn kiểu Windows (dấu gạch chéo ngược hoặc gạch chéo xuôi), trích xuất thành phần cuối, và trả về `"." + extension.lower()` (ví dụ `.dll`, `.exe`). Trả về `""` nếu không tìm thấy dấu chấm; `None` nếu path là None.

---

## Các Model Node Đồ Thị (`graph/models.py`)

Tất cả các loại node đều là các đối tượng `@dataclass` thuần túy (không phải pydantic).

### `HostNode`

```python
@dataclass
class HostNode:
    id: str              # hostname.lower() — stable graph key
    hostname: str        # original case
    ip: str              # from topology; "0.0.0.0" for unknown hosts
    os: str              # from topology; "unknown" for unknown hosts
    zone: Zone           # from topology.enrich(); Zone.Unknown for unknown hosts
    criticality: Criticality  # from topology.enrich(); Criticality.UNKNOWN for unknown hosts
    node_type: str = "Host"
```

### `ProcessNode`

```python
@dataclass
class ProcessNode:
    id: str              # = process_guid from the log event
    name: str | None
    path: str | None
    command_line: str | None
    parent_guid: str | None
    parent_process_name: str | None
    host: str            # hostname (original case), for fallback host resolution
    timestamp: datetime | None
    user_sid: str | None = None
    integrity_level: str | None = None
    hashes: dict = field(default_factory=dict)
    node_type: str = "Process"
```

### `FileNode`

```python
@dataclass
class FileNode:
    id: str              # "{process_guid}|{image_loaded}|{seq}" — unique per load event
    name: str | None     # filename without path
    path: str | None     # full DLL path
    extension: str | None  # lower-cased, dot-prefixed
    is_signed: bool | None
    is_injected: bool
    api_hooking_detected: bool
    host: str            # hostname, for fallback host resolution
    timestamp: datetime | None
    signature_vendor: str | None = None
    hooked_functions: list = field(default_factory=list)
    node_type: str = "File"
```

`FileNode.id` bao gồm một bộ đếm thứ tự (`seq`) vì cùng một tiến trình có thể tải cùng đường dẫn DLL nhiều lần; mỗi sự kiện tải tạo ra một node riêng biệt.

### `Edge`

```python
@dataclass
class Edge:
    src_id: str
    dst_id: str
    edge_type: str   # "SPAWNED" | "LOADED" | "EXHIBITED" | "RUNS_ON"
    timestamp: datetime
    attrs: dict = field(default_factory=dict)
```

---

## Các Loại Cạnh

| Loại cạnh | src → dst | Các khóa `attrs` chính | Ngữ nghĩa |
|-----------|----------|----------------------|-----------|
| `RUNS_ON` | ProcessNode → HostNode | (không có) | Tiến trình chạy trên host này |
| `SPAWNED` | ProcessNode → ProcessNode | (không có) | Tiến trình cha sinh ra tiến trình con |
| `LOADED` | ProcessNode → FileNode | `is_injected` | Tiến trình đã tải DLL này |
| `EXHIBITED` | ProcessNode → ProcessNode (tự vòng lặp) | `behavior`, `target`, `granted_access`, `reason` | Tiến trình đã biểu hiện hành vi được EDR phát hiện |

Mỗi cạnh đều mang một `timestamp`. Đối với các cạnh `EXHIBITED`, src và dst là cùng id node (tiến trình đã biểu hiện hành vi).

### Phân giải host (`host_of`)

Matcher cần host của bất kỳ phần tử nào. Thuật toán `NetworkXBackend.host_of(node_id)`:

1. Nếu node là `HostNode`, trả về trực tiếp.
2. Nếu node là `ProcessNode`:
   a. Theo dõi các cạnh `RUNS_ON` từ node; trả về `HostNode` đích đầu tiên.
   b. Nếu không có cạnh `RUNS_ON`, tra cứu theo `ProcessNode.host` (chuỗi hostname).
3. Nếu node là `FileNode`:
   a. Theo dõi các cạnh `LOADED` đến để tìm tiến trình tải.
   b. Gọi đệ quy `host_of(process_id)`.
   c. Nếu không có cạnh `LOADED`, tra cứu theo `FileNode.host`.

---

## Topology (`topology/network.py` + `standard_topology.yaml`)

### Các Zone (enum `Zone`)

Các giá trị zone hợp lệ (dạng chuỗi trong YAML và các tệp scenario):

| Giá trị | Mô tả |
|---------|-------|
| `DMZ` | Vùng phi quân sự (hướng ra internet) |
| `Internal_Server` | Phân đoạn máy chủ nội bộ |
| `User_Endpoint` | Phân đoạn máy trạm người dùng |
| `Cloud_SaaS` | Dịch vụ Cloud và SaaS |
| `Active_Directory` | Hạ tầng AD |
| `Unknown` | Tổng hợp — được gán cho các host không có trong topology (không bao giờ thỏa mãn bất kỳ ràng buộc không gian nào) |

### Các trường Asset (`topology/network.py::Asset`)

| Trường | Kiểu | Ghi chú |
|--------|------|---------|
| `hostname` | str | Không phân biệt hoa/thường khi tra cứu |
| `zone` | Zone | Một trong năm zone không phải Unknown |
| `criticality` | Criticality | `LOW`, `MEDIUM`, `HIGH`, hoặc `CRITICAL` |
| `os` | str | Chuỗi hệ điều hành |
| `ip` | str | Địa chỉ IP |
| `role` | str hoặc None | Mô tả vai trò tùy chọn |

### Criticality (enum `Criticality`)

Các giá trị: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`.

`UNKNOWN` là giá trị tổng hợp cho các host không có trong topology. `critical_assets_only: true` trong `spatial_constraints` của một scenario yêu cầu `criticality == CRITICAL`; `UNKNOWN` không bao giờ thỏa mãn điều này.

### Ví dụ các asset từ `standard_topology.yaml`

| Hostname | Zone | Criticality |
|----------|------|-------------|
| Web_Server_01 | DMZ | HIGH |
| Domain_Controller | Active_Directory | CRITICAL |
| File_Server_01 | Internal_Server | HIGH |
| HR_User_PC | User_Endpoint | MEDIUM |
| Finance_User_PC | User_Endpoint | MEDIUM |
| Jump_Host | Internal_Server | HIGH |

### Quy tắc dự phòng host không xác định

Nếu `topology.lookup(hostname)` trả về `None`:

- `HostNode` được tạo với `zone=Zone.Unknown`, `criticality=Criticality.UNKNOWN`, `ip="0.0.0.0"`, `os="unknown"`.
- Cổng không gian `_spatial_ok()` trong `engine/matcher.py` từ chối tất cả host có `zone == Zone.Unknown` (nó không bao giờ bằng bất kỳ mục `applicable_zones` nào, chỉ có thể chứa năm chuỗi zone thực).
- Các sự kiện từ host không xác định được lưu trữ trong đồ thị nhưng không thể khớp bất kỳ bước scenario nào.
- Đây là điều làm cho acceptance test `no_detection_wrong_zone.jsonl` có tính xác định: các sự kiện được đặt trên host DMZ không thể thỏa mãn ràng buộc không gian `["Internal_Server", "User_Endpoint"]` của SCEN-2026-001.
