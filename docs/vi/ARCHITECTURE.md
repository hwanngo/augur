[English](../en/ARCHITECTURE.md) | **Tiếng Việt**

# FutureScope — Kiến Trúc

Tài liệu này mô tả kiến trúc pipeline đầy đủ, lớp trừu tượng `GraphBackend`, mô hình dữ liệu đồ thị tri thức có thời gian (temporal knowledge graph), các quyết định thiết kế, và điểm nối Phase 2.

Tài liệu liên quan: [ENGINE.vi.md](ENGINE.md) | [DATA_MODEL.vi.md](DATA_MODEL.md) | [SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) | [API.vi.md](API.md)

---

## Tổng Quan Pipeline

FutureScope là một pipeline đơn chiều. Mỗi giai đoạn là một module độc lập đứng sau một giao diện rõ ràng; không có giai đoạn nào gọi ngược lại giai đoạn trước đó.

```
sample_data/*.jsonl          (hoặc bất kỳ đường dẫn log JSONL nào)
        │
        │  ingest/jsonl.py
        │  read_jsonl(path) → list[dict]
        │  Reads lines, skips blanks, raises IngestError(line=N) on bad JSON.
        ▼
list[dict]  (raw events)
        │
        │  normalize/ecs.py
        │  normalize_events(raws) → list[NormalizedEvent]
        │  Maps each raw dict to a stable internal dataclass (ECS-style field names).
        │  Pure function, no I/O, fully deterministic.
        ▼
list[NormalizedEvent]
        │
        │  graph/builder.py  +  topology/network.py
        │  build_graph(events, topology, backend) → None  (mutates backend)
        │  Iterates events sorted by timestamp.
        │  HostNode enriched from topology.enrich(hostname) — authoritative zone/criticality.
        │  Unknown hosts → zone=Unknown, criticality=UNKNOWN.
        ▼
GraphBackend  (temporal knowledge graph)
        │                    ┌─ NetworkXBackend  (default, in-memory, zero infra)
        │  graph/interface.py └─ Neo4jBackend    (opt-in, docker-compose)
        │
        │  engine/matcher.py
        │  match_scenario(scenario, backend) → (matched_len, list[Candidate])
        │  Longest-valid-prefix DFS; spatial + temporal + link_scope gates.
        ▼
(matched_len, chain)  per scenario
        │
        │  engine/scoring.py
        │  build_detection(scenario, matched_len, chain) → Detection
        │  rank(detections, min_proximity) → list[Detection]
        ▼
list[Detection]  (ranked, filtered by min_proximity)
        │
        │  api/app.py  (FastAPI)
        │  GET /api/detections  →  JSON list
        │  Static files mounted at /  (src/futurescope/web/)
        ▼
Web dashboard  (index.html + app.js, vanilla JS, no build step)
```

---

## Các Giai Đoạn Pipeline — Trách Nhiệm Module

### `ingest/jsonl.py`

- `read_jsonl(path)` đọc tệp từng dòng một. Các dòng trống được bỏ qua. Bất kỳ JSON không hợp lệ nào đều ném `IngestError` kèm số dòng. Trả về `list[dict]`.
- Không có kiểm tra hợp lệ cho các trường sự kiện — việc đó được thực hiện ở `normalize/`.

### `normalize/ecs.py`

- `NormalizedEvent` là một `@dataclass` với tên trường theo phong cách ECS (`process_name`, `command_line`, `image_loaded`, `is_injected`, `behavior`, v.v.).
- `normalize_event(raw)` phân nhánh theo `event_id`: `1` → `process_create`, `7` → `image_load`, `"edr"` → `behavior`. Các event ID không xác định ném `ValueError`.
- `_ext(path)` trích xuất phần mở rộng viết thường có dấu chấm đầu từ đường dẫn Windows hoặc POSIX.
- Hàm này là thuần túy (không có I/O, không thay đổi biến toàn cục); cùng một đầu vào luôn cho ra cùng một đầu ra.

### `topology/network.py`

- `load_topology(path)` đọc `standard_topology.yaml` và kiểm tra hợp lệ với model pydantic `Topology` (`extra=forbid`).
- `Topology.enrich(hostname)` thực hiện tra cứu không phân biệt hoa/thường và trả về `(Zone, Criticality)`. Hostname không xác định → `(Zone.Unknown, Criticality.UNKNOWN)`.
- Các trường `zone` được cung cấp từ sự kiện sẽ bị **bỏ qua** tại thời điểm khớp — topology là nguồn xác thực duy nhất.

### `graph/builder.py`

- `build_graph(events, topology, backend)` gọi `backend.reset()` trước, sau đó duyệt các sự kiện theo thứ tự được cung cấp (phía gọi sắp xếp theo `timestamp` trong `pipeline.py`).
- Đối với `process_create`: tạo `ProcessNode`, thêm cạnh `RUNS_ON` đến host, và (nếu có `parent_process_guid`) thêm cạnh `SPAWNED` từ cha đến con.
- Đối với `image_load`: tạo `FileNode` với ID duy nhất `{process_guid}|{image_loaded}|{seq}` (số thứ tự xử lý trường hợp cùng DLL được load nhiều lần bởi cùng một tiến trình), thêm cạnh `LOADED` từ tiến trình đến tệp.
- Đối với `behavior`: thêm cạnh `EXHIBITED` tự tham chiếu vào node tiến trình (src == dst == `process_guid`) mang `behavior`, `target`, `granted_access`, `reason` trong `attrs`.

### `engine/matcher.py` + `engine/criteria.py`

Xem [ENGINE.vi.md](ENGINE.md) để biết thuật toán đầy đủ. Tóm tắt:

- `_find_candidates(scenario, step, backend)` xây dựng tập ứng viên cho một bước: chạy `find_nodes` hoặc `edges_from("EXHIBITED")` tùy thuộc vào việc bước đó có phải là behavior step hay không, lọc theo ràng buộc không gian.
- `match_scenario(scenario, backend)` thực hiện DFS xác định để tìm tiền tố hợp lệ dài nhất. Trả về `(matched_len, chain)`.

### `engine/scoring.py`

- `Detection` là một `@dataclass` với các trường công khai (`scenario_id`, `name`, `severity`, `proximity`, `matched_steps`, `missing_steps`, `affected_hosts`, `affected_zones`, `hunting_queries`) và ba trường riêng tư (`_latest_ts`, `_latest_ts_epoch`, `_severity_rank`) chỉ dùng cho việc sắp xếp.
- `build_detection()` xây dựng một `Detection` từ một scenario và chuỗi đã khớp.
- `rank(detections, min_proximity=0.30)` lọc `proximity >= min_proximity` và sắp xếp theo `(-proximity, -_severity_rank, -_latest_ts_epoch)`.

### `engine/runner.py`

- `run_engine(backend, scenarios, min_proximity=0.30)` duyệt qua tất cả các scenario, gọi `match_scenario`, gọi `build_detection` cho bất kỳ kết quả khớp nào khác không, sau đó gọi `rank`. Một lần gọi hàm điều khiển toàn bộ vòng lặp phát hiện.

### `pipeline.py`

- `_select_backend()` kiểm tra biến môi trường `FUTURESCOPE_BACKEND`; trả về `Neo4jBackend` nếu được đặt là `"neo4j"`, ngược lại trả về `NetworkXBackend`.
- `build_backend(paths, topology, backend=None)` tải các sự kiện từ tất cả các đường dẫn, sắp xếp theo timestamp, gọi `build_graph`.
- `default_topology()` / `default_scenarios()` tải từ `standard_topology.yaml` đóng gói sẵn trong package và thư mục `scenarios/` cấp repo.

### `api/app.py`

- `create_app(log_paths=None)` xây dựng đồ thị một lần khi khởi động và trả về một ứng dụng FastAPI. Đồ thị không được xây dựng lại theo từng yêu cầu.
- `_public(d)` loại bỏ bất kỳ khóa nào bắt đầu bằng `_` khỏi kết quả `asdict(Detection)` trước khi trả về JSON.
- Các tệp tĩnh được gắn kết tại `/` từ `src/futurescope/web/` sử dụng `StaticFiles(html=True)`.

### `demo.py`

- `run_headless(log_paths, min_proximity)` in hộp tóm tắt phát hiện ra stdout.
- `main(argv)` phân tích các tham số CLI (`--logs`, `--min-proximity`, `--no-serve`, `--port`), gọi `run_headless`, sau đó tùy chọn khởi động `uvicorn`.

---

## Lớp Trừu Tượng GraphBackend

### Giao Diện (`graph/interface.py`)

```python
class GraphBackend(ABC):
    def add_host(self, host: HostNode) -> None
    def add_process(self, proc: ProcessNode) -> None
    def add_file(self, f: FileNode) -> None
    def add_edge(self, src_id: str, dst_id: str, edge_type: str,
                 timestamp: datetime, **attrs) -> None
    def find_nodes(self, node_type: str, predicate: Callable[[Node], bool]) -> list[Node]
    def edges_from(self, node_id: str, edge_type: str | None = None) -> list[Edge]
    def host_of(self, node_id: str) -> HostNode | None
    def get_node(self, node_id: str) -> Node | None
    def reset(self) -> None
```

Engine và builder chỉ phụ thuộc vào ABC này. Việc thay thế backend không yêu cầu bất kỳ thay đổi nào cho engine.

**Hợp đồng thứ tự:** cả `find_nodes` và `edges_from` phải trả về kết quả được sắp xếp theo `(timestamp, id)` để đảm bảo DFS duyệt xác định. Cả hai triển khai hiện có đều thỏa mãn điều này.

### `NetworkXBackend` (`graph/networkx_backend.py`)

- Bọc một `networkx.MultiDiGraph`.
- Các node được lưu trữ dưới dạng graph node với thuộc tính `obj=<dataclass>` và `node_type=<str>`.
- Các cạnh được lưu trữ với `edge_type`, `timestamp`, và dict `attrs`.
- `host_of(node_id)`:
  - Đối với `ProcessNode`: theo dõi các cạnh `RUNS_ON`; sử dụng tra cứu hostname làm phương án dự phòng nếu không có cạnh.
  - Đối với `FileNode`: theo dõi các cạnh `LOADED` đến để tìm tiến trình tải, sau đó phân giải host của tiến trình đó.
- Mặc định cho tất cả các test và `make demo`.

### `Neo4jBackend` (`graph/neo4j_backend.py`)

- Yêu cầu `uv sync --extra neo4j` để cài đặt driver (`neo4j>=6.2.0`).
- Sử dụng `MERGE` để tạo node idempotent.
- Các cạnh được lưu trữ dưới dạng các quan hệ được đặt tên (ví dụ: `MATCH (a)-[r:EXHIBITED {ts:$ts}]->(b)`).
- `host_of` sử dụng duyệt đường dẫn Cypher: `MATCH (p {id:$id})-[:RUNS_ON]->(h:Host)`.
- `reset()` chạy `MATCH (n) DETACH DELETE n`.
- Tham số kết nối: `NEO4J_URI` (mặc định `bolt://localhost:7687`), `NEO4J_USER` (mặc định `neo4j`), `NEO4J_PASSWORD` (mặc định `futurescope`).
- Được kích hoạt bởi `FUTURESCOPE_BACKEND=neo4j`. docker-compose cung cấp Neo4j 5.26 trên cổng 7474/7687.
- **Không bao giờ được import bởi bộ test mặc định.** Hai integration test trong `tests/test_neo4j_backend.py` được bảo vệ bởi `FUTURESCOPE_NEO4J_TEST=1`.

---

## Đồ Thị Tri Thức Có Thời Gian

### Các Loại Node

| Loại | Các trường chính | Được tạo từ |
|------|-----------------|-------------|
| `HostNode` | `id` (hostname.lower()), `hostname`, `ip`, `os`, `zone`, `criticality` | `topology.enrich()` tại sự kiện đầu tiên của host đó |
| `ProcessNode` | `id` (= `process_guid`), `name`, `path`, `command_line`, `parent_guid`, `parent_process_name`, `host`, `timestamp`, `user_sid`, `integrity_level`, `hashes` | EID 1 (process_create) |
| `FileNode` | `id` (`{process_guid}\|{image_loaded}\|{seq}`), `name`, `path`, `extension`, `is_signed`, `is_injected`, `api_hooking_detected`, `host`, `timestamp`, `signature_vendor`, `hooked_functions` | EID 7 (image_load) |

### Các Loại Cạnh

| Loại cạnh | Nguồn → Đích | Thuộc tính chính | Được tạo từ |
|-----------|-------------|-----------------|-------------|
| `RUNS_ON` | ProcessNode → HostNode | (không có ngoài timestamp) | EID 1 |
| `SPAWNED` | ProcessNode (cha) → ProcessNode (con) | (không có ngoài timestamp) | EID 1 với `parent_process_guid` |
| `LOADED` | ProcessNode → FileNode | `is_injected` | EID 7 |
| `EXHIBITED` | ProcessNode → ProcessNode (tự vòng lặp) | `behavior`, `target`, `granted_access`, `reason` | Sự kiện EDR behavior |

Mỗi cạnh đều mang một `timestamp` (timestamp của sự kiện). Đây là cơ sở cho tất cả các kiểm tra cửa sổ thời gian.

### Dự Phòng Host Không Xác Định

Nếu `topology.enrich(hostname)` không tìm thấy asset phù hợp, `HostNode` được tạo với `zone=Zone.Unknown` và `criticality=Criticality.UNKNOWN`. Cổng không gian `_spatial_ok()` trong matcher từ chối bất kỳ host nào có `zone == Zone.Unknown` — nó không bao giờ có thể thỏa mãn `applicable_zones` của bất kỳ scenario nào. Các sự kiện từ host không xác định được lưu trữ trong đồ thị nhưng không bao giờ có thể thỏa mãn các bước scenario.

---

## Sơ Đồ Luồng Dữ Liệu

```
JSONL files
    │
    │  (line N) {"event_id": 1, "host": "HR_User_PC", "process_guid": "p1", ...}
    ▼
NormalizedEvent(kind="process_create", host="HR_User_PC", process_guid="p1", ...)
    │
    │  topology.enrich("HR_User_PC") → (Zone.User_Endpoint, Criticality.MEDIUM)
    ▼
HostNode(id="hr_user_pc", zone=User_Endpoint, criticality=MEDIUM)
ProcessNode(id="p1", name="dropper.exe", path="C:\\...\\Temp\\dropper.exe", ...)
Edge(src="p1", dst="hr_user_pc", edge_type="RUNS_ON", timestamp=...)
    │
    │  scenario step: Node_Type=Process, ProcessPath={regex:...}, CommandLine={regex:...}
    │  applicable_zones: ["Internal_Server", "User_Endpoint"]
    ▼
Candidate(element_id="p1", timestamp=..., host=HostNode("HR_User_PC"))
    │
    │  DFS extends chain: step 2 candidates filtered by same_host + temporal window
    ▼
chain = [Candidate(p1), Candidate(p2), Candidate(file_id), ...]
    │
    │  proximity = len(chain) / total_steps
    ▼
Detection(scenario_id="SCEN-2026-001", proximity=1.0, matched_steps=[...], ...)
```

---

## Các Quyết Định Thiết Kế

### NetworkX làm backend đồ thị mặc định

Một cơ sở dữ liệu đồ thị liên tục (Neo4j, ArangoDB) sẽ tạo thêm gánh nặng vận hành, yêu cầu một dịch vụ đang chạy cho mỗi test, và không mang lại lợi ích gì cho mô hình thực thi theo lô, chạy một lần của Phase 1. NetworkX cung cấp một multigraph trong bộ nhớ đầy đủ tính năng với các cạnh có kiểu và đủ khả năng xử lý kích thước đồ thị dự kiến (hàng trăm đến vài nghìn node mỗi lần chạy theo lô). ABC `GraphBackend` có nghĩa là quyết định này có thể được đảo ngược sau này mà không cần thay đổi engine.

### Tính xác định quan trọng hơn hiệu năng

Tất cả các tập ứng viên được sắp xếp theo `(timestamp, element_id)` trước khi DFS duyệt. Điều này có nghĩa là thuật toán luôn tạo ra cùng một chuỗi cho cùng dữ liệu — điều quan trọng đối với một công cụ phải có thể kiểm toán và tái tạo được. Không có tính ngẫu nhiên, không đọc thời gian thực, và không có thứ tự dựa trên hash ở bất kỳ đâu trong engine.

### Tiền tố hợp lệ dài nhất (không phải chuỗi con đầy đủ)

Mô hình tiền tố nắm bắt trực giác kill-chain: một cuộc tấn công tiến triển theo từng giai đoạn; nếu giai đoạn 3 thất bại, giai đoạn 4 và 5 chưa xảy ra bất kể liệu có sự kiện khớp trong log hay không. Điều này làm cho điểm proximity có ý nghĩa ngữ nghĩa là "kẻ tấn công đã tiến xa đến đâu trong kill chain", và tránh điểm cao giả từ các sự kiện khớp riêng lẻ.

### Dashboard vanilla-JS tĩnh

Không có bước build, không có node_modules, không có bundler. Dashboard là một tệp `index.html` + `app.js` duy nhất được FastAPI's `StaticFiles` gắn kết. Điều này giữ cho demo có thể chạy từ `make install` mới với toolchain bổ sung bằng không.

### Topology là nguồn xác thực tuyệt đối

Các trường `zone` được cung cấp từ sự kiện (có thể bị kẻ tấn công kiểm soát hoặc bị cấu hình sai) bị bỏ qua. Chỉ `standard_topology.yaml` xác định zone và mức độ quan trọng của một host. Điều này làm cho các ràng buộc không gian trở nên bền vững trước việc thao túng log.

### uv để quản lý phụ thuộc

`uv` mang tính xác định, nhanh chóng và xử lý cả việc tạo venv và cài đặt package trong một lệnh (`uv sync`). `pyproject.toml` định nghĩa tất cả các phụ thuộc; `uv.lock` (được tạo bởi uv) ghim chúng lại. Điều này đảm bảo môi trường có thể tái tạo được trên các máy khác nhau và CI.

---

## Điểm Nối Phase 2

**Trạng thái:** Chỉ được ghi lại. Không có code Phase 2 nào tồn tại trong repository này.

### Phase 2 sẽ thêm gì

Một thành phần LLM sinh tạo đọc thư viện scenario hiện có (`scenarios/*.yaml`) và topology chuẩn (`standard_topology.yaml`) và tổng hợp các *mutation scenario* — các tệp YAML hợp lệ theo schema đại diện cho các biến thể tấn công mới, các hoán vị, hoặc các thích nghi zero-day của các kỹ thuật đã biết.

### Điểm nối ở đâu

```
[LLM synthesis]
        │
        │  emits one or more schema-valid scenario YAML files
        ▼
scenarios/*.yaml   ←── SEAM: LLM writes here, loader reads here
        │
        │  scenarios/loader.py
        │  load_scenarios(directory)
        ▼
[existing deterministic engine, unchanged]
```

Điểm nối nằm ở ranh giới hệ thống tệp giữa các tệp YAML và `load_scenarios()`. LLM hoạt động ngoại tuyến (không nằm trong đường dẫn hot path); các kết quả đầu ra của nó được kiểm tra hợp lệ bởi cùng schema pydantic như các scenario được viết thủ công trước khi engine tiếp nhận. Nếu LLM tạo ra YAML không hợp lệ hoặc vi phạm schema, loader ném `ValueError` — engine không bao giờ nhận được nó.

### Tại sao không cần thay đổi engine

- Các scenario đã là dữ liệu khai báo, không phải code.
- Engine tiêu thụ các đối tượng `list[Scenario]`, không phải tên tệp. Nó không phân biệt được các scenario viết thủ công với các scenario được tổng hợp.
- Kiểm tra hợp lệ schema (`extra=forbid`, biên dịch regex, thứ tự bước) hoạt động như một tường lửa an toàn kiểu dữ liệu giữa kết quả đầu ra LLM và engine.

### Các ràng buộc thiết kế cho Phase 2 (chưa xây dựng, nhưng có ý định)

- LLM nên chạy ngoại tuyến (chế độ theo lô) và ghi vào một thư mục staging, không trực tiếp vào `scenarios/`.
- Một bước xem xét (do con người hoặc tự động) nên kiểm tra hợp lệ các scenario được tổng hợp trước khi chúng được đưa vào thư viện trực tiếp.
- Các kết quả phát hiện cho cùng log phải giữ nguyên bất kể có hay không có các scenario được tổng hợp — engine xác định đảm bảo điều này.
