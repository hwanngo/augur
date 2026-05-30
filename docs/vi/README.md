[English](../en/README.md) | **Tiếng Việt**

# FutureScope

**Nền tảng săn tìm mối đe dọa chủ động và kiểm chứng rủi ro, hoàn toàn tất định, không dùng AI.**

FutureScope trả lời một câu hỏi duy nhất theo cách tất định và không cần bất kỳ LLM nào: *"Liệu kịch bản thảm họa này có đang âm thầm diễn ra bên trong tổ chức của tôi hay không — và nếu có, thì chính xác đó là kịch bản nào?"* Hệ thống nhận vào nhật ký endpoint thô (JSON Lines), chuẩn hóa chúng theo lược đồ kiểu ECS, và chiếu lên đồ thị tri thức thời gian được bổ sung bởi tô-pô mạng chuẩn. Một thư viện các kịch bản tấn công được định nghĩa sẵn sau đó được đối chiếu với đồ thị bằng thuật toán longest-valid-prefix subsequence, đảm bảo cả ràng buộc cửa sổ thời gian lẫn ràng buộc không gian (host-zone). Mỗi kết quả khớp tạo ra một phát hiện được xếp hạng với điểm proximity, dấu vết từng bước, và các câu truy vấn săn tìm KQL/Sigma sẵn sàng sao chép — được hiển thị qua endpoint JSON FastAPI và dashboard viết bằng vanilla-JS.

Không có lời gọi LLM, không có mô hình xác suất, không có hộp đen suy luận. Mọi kết quả đều hoàn toàn có thể tái tạo và giải thích được khi cung cấp cùng một tệp nhật ký và tệp kịch bản.

---

## Mục đích của Repo

Các đội SOC ngày nay đối mặt với hai vấn đề cộng hưởng nhau. Vấn đề thứ nhất là **mệt mỏi cảnh báo**: các công cụ phát hiện thông thường được tối ưu để tạo ra càng nhiều tín hiệu càng tốt, vùi lấp các nhà phân tích trong tiếng ồn và hướng sự chú ý của họ gần như hoàn toàn vào "quá khứ gần" — phân loại sự kiện của hôm qua thay vì săn mối đe dọa của ngày mai. Vấn đề thứ hai là sự vắng mặt của **lăng kính kiểm chứng kill-chain**: ngay cả khi các sự kiện đáng ngờ xuất hiện, cũng không có cơ chế để tự động hỏi liệu những sự kiện đó có phải là bước đầu của một *kịch bản thảm họa cụ thể, có tên gọi* đang diễn ra hay không.

FutureScope được xây dựng để giải quyết cả hai vấn đề cùng một lúc. Triết lý cốt lõi của nó hoàn toàn bác bỏ mô hình tối đa hóa cảnh báo. Thay vì hỏi "sự kiện này có trông đáng ngờ không?", nó hỏi "liệu mẫu kill-chain X có đang tiến triển bên trong mạng này không, và kẻ tấn công đã đi được bao xa?". Mỗi phát hiện đều gắn với một kịch bản có tên, do con người viết; mỗi điểm proximity là thước đo trực tiếp về số bước kill-chain có thứ tự đã được quan sát; mỗi kết quả đều đi kèm các bước khớp chính xác, trên host nào, tại dấu thời gian nào, và bằng chứng nào vẫn còn thiếu.

Tài liệu nhiệm vụ xác định **mục tiêu hoạt động kép** cho FutureScope:

- **Phát hiện**: Với dữ liệu nhật ký trực tiếp hoặc gần đây, xác định các kịch bản tấn công nào đang tích cực diễn ra, được xếp hạng theo mức độ tiến triển của kill-chain và mức độ nghiêm trọng của kịch bản.
- **Đánh giá Tư thế Bảo mật**: Tại bất kỳ thời điểm nào — ngay cả khi không có sự cố đang xảy ra — các điểm proximity trên tất cả các kịch bản cho tổ chức một thước đo định lượng về tư thế phơi nhiễm hiện tại. Một kịch bản đang ở mức 40% proximity là ưu tiên săn tìm ngay cả khi chưa có cảnh báo nào kích hoạt.

Giai đoạn 1 của dự án cung cấp engine hoàn toàn tất định, không dùng AI để làm nền tảng cho cả hai hoạt động. Giai đoạn 2 (đã được tài liệu hóa, chưa được xây dựng) bổ sung một lớp Generative AI đọc thư viện kịch bản tĩnh và tô-pô để tổng hợp các *kịch bản đột biến* dưới dạng YAML hợp lệ theo lược đồ — đưa trực tiếp vào cùng engine đó mà không cần thay đổi code. Engine tất định phải tồn tại và được chứng minh là chính xác trước khi lớp AI được thêm vào; đó là thứ tự rõ ràng của tài liệu nhiệm vụ.

---

## Bằng chứng Khái niệm

### Đầu ra của engine

Chạy `make engine` với `sample_data/acceptance/demo.jsonl` đi kèm sẽ in ra:

```
========================================================================
FutureScope — 2 scenario(s) matched (min_proximity=0.3)
========================================================================
[CRITICAL ] Credential Theft via Malicious DLL Injection and LSASS Access
           SCEN-2026-001 — 5/5 steps — 100% — hosts: HR_User_PC
[CRITICAL ] Ransomware Staging via Shadow Copy Deletion and Mass File Rename
           SCEN-2026-009 — 3/4 steps — 75% — hosts: File_Server_01
           missing: Ransom_Note_Drop
========================================================================
```

- **SCEN-2026-001** — tất cả 5 bước kill-chain khớp trong cửa sổ thời gian của chúng trên `HR_User_PC` (zone User_Endpoint). proximity = 100%.
- **SCEN-2026-009** — 3 trong 4 bước khớp trên `File_Server_01` (zone Internal_Server); `Ransom_Note_Drop` chưa được quan sát. proximity = 75%.
- Hoạt động bình thường của `Finance_User_PC` (Chrome + Notepad, DLL đã ký) tạo ra **không phát hiện nào** — không kịch bản nào đạt ngưỡng 0.30. Engine không kích hoạt trên nhiễu.

### Bằng chứng kiểm thử

```
146 passed, 2 skipped
```

2 test bị bỏ qua là các integration test Neo4j theo opt-in (được khóa bởi `FUTURESCOPE_NEO4J_TEST=1`). 146 test đang pass bao phủ toàn bộ bề mặt chấp nhận: true-positive = 100% proximity, khớp một phần = 60% (3/5 bước), dữ liệu bình thường tạo ra không phát hiện nào (bảo vệ FP), vi phạm cửa sổ thời gian chặn các bước tiếp theo mà không phá vỡ các bước trước, và không khớp ràng buộc không gian (sai zone host) chặn đúng toàn bộ phát hiện.


---

## Cách Sử Dụng

### Điều kiện tiên quyết

- **uv** — trình quản lý môi trường và gói của dự án. Cài đặt theo hướng dẫn chính thức (chạy trên macOS, Linux và Windows — không cần thiết lập gì trước):
  👉 **https://docs.astral.sh/uv/getting-started/installation/**

  ```bash
  # macOS / Linux
  curl -LsSf https://astral.sh/uv/install.sh | sh
  # Windows (PowerShell)
  powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
  ```

- **Python 3.14+** — dự án yêu cầu `>=3.14`. Bạn không cần tự cài Python; `uv` sẽ tự tải về cho bạn (xem hướng dẫn):
  👉 **https://docs.astral.sh/uv/guides/install-python/**

  ```bash
  uv python install 3.14
  ```

**Không bao giờ dùng `pip` trực tiếp hay `python -m venv`** — dự án được quản lý hoàn toàn bằng `uv`.

### Thiết lập

```bash
git clone <repo-url> future-scope
cd future-scope
make install     # runs: uv sync — creates venv, installs project + dev dependencies
```

### Chạy engine (không giao diện)

```bash
make engine
```

Chạy toàn bộ pipeline với `sample_data/acceptance/demo.jsonl` và in các phát hiện được xếp hạng ra stdout, rồi thoát. Hữu ích cho CI, scripting, hoặc kiểm tra nhanh.

### Chạy demo đầy đủ với dashboard

```bash
make demo
```

Khởi động server FastAPI tại **http://127.0.0.1:8000**, phục vụ corpus "enterprise day" thực tế ~2.000 sự kiện (`sample_data/corpus/enterprise_day.jsonl`) để bảng điều khiển trông giống một luồng SOC thật — khoảng **23 phát hiện, 11 ở mức 100%**. (Dùng `make demo-min` để phục vụ mẫu 2-cuộc-tấn-công gọn gàng thay thế.)

> Dashboard hiển thị các **phát hiện** — các kịch bản khớp với *luồng log đã nạp* — chứ không phải toàn bộ thư viện 104 kịch bản. Để săn dữ liệu của bạn, trỏ `--logs` đến tệp JSONL của bạn (xem bên dưới).

Dashboard hiển thị mỗi kịch bản khớp dưới dạng một thẻ chứa:

- Tên kịch bản, ID, nhãn mức độ nghiêm trọng, và host bị ảnh hưởng.
- Thanh proximity (ví dụ: 75%) hiển thị kẻ tấn công đã tiến xa đến đâu trong kill-chain.
- Chi tiết từng bước — xanh lá cho các bước đã khớp, xám cho các bước còn thiếu — mỗi bước hiển thị host, dấu thời gian, và bằng chứng đã khớp.
- Các câu truy vấn săn tìm **KQL** và **Sigma** có thể mở rộng và sao chép, sẵn sàng dán vào SIEM của bạn.
- Thanh trượt min-proximity để giảm ngưỡng và phát hiện tín hiệu yếu hơn.

### Trỏ engine vào nhật ký của bạn

```bash
uv run python -m futurescope.demo --logs path/to/your.jsonl --min-proximity 0.3
```

Thêm `--no-serve` để in kết quả và thoát mà không khởi động web server.

Nhật ký đầu vào phải là định dạng **JSON Lines** (một đối tượng JSON trên mỗi dòng). Mỗi sự kiện cần chứa ít nhất:

```json
{"timestamp": "2026-01-15T08:23:11Z", "hostname": "MY_HOST", "event_type": "process_create", "process_name": "cmd.exe", "process_path": "C:\\Windows\\System32\\cmd.exe", "command_line": "cmd.exe /c whoami", "parent_process_name": "explorer.exe"}
```

Xem [docs/DATA_MODEL.vi.md](DATA_MODEL.md) để biết toàn bộ lược đồ sự kiện, tất cả các giá trị `event_type` được hỗ trợ, và tham chiếu đầy đủ trường `NormalizedEvent`.

### Truy vấn API trực tiếp

```bash
curl http://127.0.0.1:8000/api/detections
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.1"
```

Xem [docs/API.vi.md](API.md) để biết tham chiếu endpoint REST đầy đủ và các ví dụ phản hồi.

### Thêm kịch bản của bạn

Thêm tệp YAML mới vào thư mục con `scenarios/<category>/` phù hợp theo lược đồ đã được kiểm chứng. Không cần thay đổi code — bộ tải tự động phát hiện tất cả tệp YAML theo cách đệ quy.

Xem [docs/SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) để biết tham chiếu lược đồ đầy đủ, các dạng toán tử, ngữ nghĩa `temporal_link`, và danh sách kiểm tra từng bước.

### Chạy với Docker (toàn bộ stack)

Yêu cầu **Docker** với Compose v2.

```bash
make up    # build image + khởi động ứng dụng FastAPI và Neo4j (ở nền)
make down  # dừng container (named volumes vẫn giữ lại — dữ liệu tồn tại qua các lần khởi động lại)
make logs  # xem log của container app
```

`make up` chạy `docker compose up -d --build` và khởi động hai service:

- **app** — FastAPI + dashboard được build từ `Dockerfile` (Python 3.14, uv, extra `neo4j`), xuất bản tại **http://localhost:8000**. Chờ Neo4j khỏe mạnh trước khi khởi động.
- **neo4j** — Neo4j 5.26, cổng 7474 (trình duyệt) + 7687 (Bolt), named volumes `neo4j_data` và `neo4j_logs` để dữ liệu đồ thị tồn tại qua các chu kỳ `down`/`up`. Đăng nhập trình duyệt: `neo4j` / `futurescope`.

Cả hai service đều nằm trên mạng bridge `futurescope` chuyên dụng với `restart: unless-stopped`.

Để chạy Neo4j trong Docker trong khi giữ engine/demo chạy cục bộ:

```bash
make neo4j-local   # khởi động chỉ service neo4j trong Docker, chạy demo cục bộ kết nối vào đó
```

Việc khớp kịch bản, tính điểm, và API là giống hệt nhau bất kể backend — chỉ có lớp lưu trữ đồ thị thay đổi. Xem [docs/ARCHITECTURE.vi.md](ARCHITECTURE.md) để biết thiết kế trừu tượng hóa backend đầy đủ.

`make demo`, `make test`, và tất cả unit test **không bao giờ yêu cầu Docker hay Neo4j** — chúng dùng backend NetworkX trong bộ nhớ.

---

## Triết lý

FutureScope **không** phải là công cụ tối đa hóa cảnh báo. Các công cụ phát hiện mối đe dọa thông thường hỏi "sự kiện này có trông đáng ngờ không?". FutureScope hỏi "liệu mẫu kill-chain có đang tiến triển không?". Nó duy trì một tô-pô đã biết là tốt, một thư viện kịch bản tấn công đã được kiểm chứng, và một quy tắc tính điểm đo lường bằng chứng đã tiến triển đến đâu trong mỗi kịch bản. Một nhà phân tích thấy chính xác bước nào đã khớp, trên host nào, tại dấu thời gian nào, và bằng chứng nào vẫn còn thiếu — biến giả thuyết thành danh sách kiểm tra săn tìm có cấu trúc thay vì một bãi dump sự kiện thô.

---

## Tính năng

- Thư viện kịch bản kill-chain nghiêm ngặt (104 kịch bản trên 10 danh mục ATT&CK, YAML, dễ đọc với con người, được kiểm soát phiên bản)
- Đồ thị tri thức thời gian với các nút có kiểu và cạnh có dấu thời gian
- Bộ khớp longest-valid-prefix: đảm bảo thứ tự bước, cửa sổ thời gian, và ràng buộc không gian host-zone
- Điểm proximity (0–100%) và danh sách các bước còn thiếu cho mỗi phát hiện
- Câu truy vấn săn tìm KQL và Sigma sẵn sàng chạy cho mỗi kịch bản
- Backend REST FastAPI + dashboard vanilla-JS — không cần bước build, không có node_modules
- Đồ thị trong bộ nhớ NetworkX (không cần hạ tầng, mặc định) với backend Neo4j opt-in
- 100% tất định: đầu vào giống hệt nhau luôn tạo ra đầu ra giống hệt nhau
- Bộ test đầy đủ (146 pass, 2 skipped là test Neo4j opt-in), TDD xuyên suốt

---

## Kiến trúc

Pipeline — một chiều, mỗi giai đoạn là một module tập trung sau một giao diện rõ ràng:

```
sample_data/*.jsonl
        │
        ▼  ingest/jsonl.py        read_jsonl → list[dict]
        │
        ▼  normalize/ecs.py       normalize_events → list[NormalizedEvent]
        │
        ▼  graph/builder.py       build_graph → GraphBackend   <── topology enrichment
        │                                                            (zone / criticality)
        ▼  engine/matcher.py      match_scenario → (matched_len, chain)
        │
        ▼  engine/scoring.py      build_detection → Detection  →  rank()
        │
        ▼  api/app.py             FastAPI  /api/detections  →  dashboard
```

Lớp đồ thị được trừu tượng hóa sau `GraphBackend` (ABC trong `graph/interface.py`):

| Backend       | Module                          | Khi nào sử dụng                   |
|---------------|---------------------------------|-----------------------------------|
| **NetworkX**  | `graph/networkx_backend.py`     | Mặc định — không cần dep bên ngoài  |
| **Neo4j**     | `graph/neo4j_backend.py`        | Opt-in qua `FUTURESCOPE_BACKEND=neo4j` |

Xem [docs/ARCHITECTURE.vi.md](ARCHITECTURE.md) để biết toàn bộ pipeline và lý do thiết kế.

---

## Bắt đầu Nhanh

### Điều kiện tiên quyết

- Python 3.14+
- [uv](https://docs.astral.sh/uv/) — trình quản lý môi trường của dự án. Cài đặt bằng:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Cài đặt và chạy

```bash
make install     # uv sync — creates venv, installs project + dev dependencies
make test        # uv run pytest -q  — full suite (Neo4j tests auto-skipped)
make engine      # print ranked detections for sample_data/acceptance/demo.jsonl, then exit
make demo        # same print, then serve dashboard at http://127.0.0.1:8000
```

Các lệnh tương đương trực tiếp (không dùng make):

```bash
uv run pytest -q
uv run python -m futurescope.demo --no-serve
uv run python -m futurescope.demo
uv run python -m futurescope.demo --logs sample_data/acceptance/demo.jsonl --min-proximity 0.20
uv run python -m futurescope.demo --logs sample_data/corpus/enterprise_day.jsonl  # corpus ~2k sự kiện ngày SOC
```

**Không bao giờ dùng `pip` trực tiếp hay `python -m venv`** — dự án được quản lý hoàn toàn bằng `uv`.

---

## Demo Chứng minh Điều gì

Chạy `make engine` (hoặc `make demo`) với `sample_data/acceptance/demo.jsonl` sẽ in ra:

```
========================================================================
FutureScope — 2 scenario(s) matched (min_proximity=0.3)
========================================================================
[CRITICAL ] Credential Theft via Malicious DLL Injection and LSASS Access
           SCEN-2026-001 — 5/5 steps — 100% — hosts: HR_User_PC
[CRITICAL ] Ransomware Staging via Shadow Copy Deletion and Mass File Rename
           SCEN-2026-009 — 3/4 steps — 75% — hosts: File_Server_01
           missing: Ransom_Note_Drop
========================================================================
```

- **SCEN-2026-001** — tất cả 5 bước khớp trong cửa sổ thời gian của chúng trên `HR_User_PC` (zone User_Endpoint). proximity = 100%.
- **SCEN-2026-009** — 3 trong 4 bước khớp trên `File_Server_01` (zone Internal_Server); `Ransom_Note_Drop` chưa được quan sát. proximity = 75%.
- Hoạt động bình thường của `Finance_User_PC` (Chrome + Notepad, DLL đã ký) tạo ra không phát hiện nào — không kịch bản nào đạt ngưỡng 0.30.

Dashboard tại `http://127.0.0.1:8000` hiển thị mỗi phát hiện dưới dạng thẻ với thanh proximity, chi tiết từng bước (xanh lá = đã khớp, xám = còn thiếu), và câu truy vấn săn tìm KQL/Sigma có thể sao chép. Thanh trượt min-proximity có thể giảm để phát hiện tín hiệu yếu.

---

## Cách Hoạt Động

Mỗi giai đoạn pipeline có một trách nhiệm duy nhất:

| Giai đoạn | Module | Chức năng |
|-----------|--------|-----------|
| Nạp dữ liệu | `ingest/jsonl.py` | Đọc JSONL thô từng dòng; phát sinh `IngestError` với số dòng khi JSON bị lỗi |
| Chuẩn hóa | `normalize/ecs.py` | Ánh xạ mỗi dict sự kiện thô thành dataclass `NormalizedEvent` sử dụng tên trường kiểu ECS |
| Xây dựng đồ thị | `graph/builder.py` | Lặp qua các sự kiện đã chuẩn hóa theo thứ tự dấu thời gian; tạo nút có kiểu và cạnh có dấu thời gian; bổ sung mỗi `HostNode` với zone và criticality từ tô-pô |
| Khớp | `engine/matcher.py` | Với mỗi kịch bản, chạy tìm kiếm DFS longest-valid-prefix tất định trên các phần tử ứng viên, kiểm tra các cổng không gian, thời gian, và link-scope tại mỗi bước |
| Tính điểm | `engine/scoring.py` | Tính `proximity = matched_len / total_steps`; lọc theo `min_proximity`; xếp hạng theo proximity → severity → recency |
| Phục vụ | `api/app.py` | Cung cấp các phát hiện được xếp hạng dưới dạng JSON; gắn dashboard tĩnh |

Chi tiết: [docs/ARCHITECTURE.vi.md](ARCHITECTURE.md) | Tìm hiểu sâu về engine: [docs/ENGINE.vi.md](ENGINE.md)

---

## Cấu trúc Dự án

| Đường dẫn | Trách nhiệm |
|-----------|-------------|
| `pyproject.toml` | Metadata gói, deps (`pydantic`, `networkx`, `fastapi`, `uvicorn`, `PyYAML`), cấu hình pytest |
| `Makefile` | `install`, `test`, `engine`, `demo`, `neo4j-local`, `up`, `down`, `logs`, `clean` |
| `Dockerfile` | Build image ứng dụng (Python 3.14, uv, extra `neo4j`) |
| `docker-compose.yml` | Toàn bộ stack app + Neo4j 5.26 với named volumes bền vững |
| `src/futurescope/enums.py` | `Severity`, `Criticality`, `Zone`, `LinkScope`, `SEVERITY_RANK` |
| `src/futurescope/topology/network.py` + `standard_topology.yaml` | Mô hình tô-pô, `load_topology()`, `enrich()` |
| `src/futurescope/scenarios/schema.py` | Mô hình đối tượng kịch bản Pydantic (`extra=forbid` xuyên suốt) |
| `src/futurescope/scenarios/loader.py` | `load_scenario()` / `load_scenarios()` |
| `scenarios/<category>/*.yaml` | 104 định nghĩa kịch bản trên 10 thư mục con danh mục ATT&CK |
| `src/futurescope/ingest/jsonl.py` | `read_jsonl()`, `IngestError` |
| `src/futurescope/normalize/ecs.py` | `NormalizedEvent`, `normalize_event()`, `normalize_events()` |
| `src/futurescope/graph/models.py` | Dataclass `HostNode`, `ProcessNode`, `FileNode`, `Edge` |
| `src/futurescope/graph/interface.py` | ABC `GraphBackend` |
| `src/futurescope/graph/networkx_backend.py` | Backend trong bộ nhớ (mặc định) |
| `src/futurescope/graph/neo4j_backend.py` | Adapter Cypher Neo4j (opt-in) |
| `src/futurescope/graph/builder.py` | `build_graph()` — sự kiện + tô-pô → đồ thị |
| `src/futurescope/engine/criteria.py` | `match_value()`, `node_matches()`, `behavior_edge_matches()`, các bản đồ khóa |
| `src/futurescope/engine/matcher.py` | `match_scenario()` — thuật toán longest-valid-prefix |
| `src/futurescope/engine/scoring.py` | `Detection`, `build_detection()`, `rank()` |
| `src/futurescope/engine/runner.py` | `run_engine()` — chạy tất cả kịch bản → phát hiện được xếp hạng |
| `src/futurescope/pipeline.py` | `build_backend()`, `_select_backend()` — builder tiện ích |
| `src/futurescope/api/app.py` | Ứng dụng FastAPI, các endpoint `/api/*`, gắn tĩnh |
| `src/futurescope/web/index.html` + `app.js` | Dashboard vanilla-JS |
| `src/futurescope/demo.py` | `run_headless()` + entrypoint CLI `main()` |
| `sample_data/*.jsonl` | Bộ dữ liệu test đã được seeded: fixture TP/partial theo từng kịch bản (phân loại theo danh mục) + `enterprise_day.jsonl` (corpus ~2k sự kiện ngày SOC với 11 cuộc tấn công được cài sẵn) |
| `tests/` | Bộ pytest — 146 pass, 2 skipped |
| `docs/` | spec, plan, SCENARIO_FORMAT, ARCHITECTURE, ENGINE, DATA_MODEL, API, CONTRIBUTING |

---

## Quy tắc Tính Điểm

```
proximity = matched_prefix_length / total_steps
```

- Chỉ **tiền tố liên tục** của các bước mới được tính. Nếu bước 3 thất bại, bước 4 và 5 không đóng góp dù chúng có sự kiện khớp — kill-chain phải tiến theo thứ tự.
- Ngưỡng báo cáo mặc định: **0.30** (≥ 30% số bước đã khớp theo chuỗi). Một kịch bản 5 bước cần ít nhất 2 bước (2/5 = 0.40 ≥ 0.30); một kịch bản 3 bước cần 1 bước (1/3 ≈ 0.33).
- Xếp hạng: **proximity giảm dần** → **severity giảm dần** (CRITICAL > HIGH > MEDIUM > LOW) → **sự kiện được khớp gần đây nhất trước**.
- Ngưỡng có thể cấu hình: `--min-proximity 0.10` trên CLI hoặc `?min_proximity=0.10` trên API.

Xem [docs/ENGINE.vi.md](ENGINE.md) để biết thuật toán đầy đủ và ví dụ minh họa.

---

## Thư viện Kịch bản

Thư viện hiện có **104 kịch bản** được tổ chức thành 10 thư mục con danh mục ATT&CK (`scenarios/initial_access/`, `execution/`, `persistence/`, `privilege_escalation/`, `defense_evasion/`, `credential_access/`, `discovery/`, `lateral_movement/`, `exfiltration/`, `impact/`), mỗi danh mục khoảng 10 kịch bản. Tên tệp mô tả chức năng; `scenario_id` (SCEN-2026-NNN) là định danh chính thức.

10 kịch bản MVP gốc tạo nền tảng cho bằng chứng khái niệm của engine:

| ID | Tên | Mức độ nghiêm trọng | Chiến thuật/Kỹ thuật MITRE |
|----|-----|---------------------|---------------------------|
| SCEN-2026-001 | Credential Theft via Malicious DLL Injection and LSASS Access | CRITICAL | TA0003/T1574, TA0006/T1003 |
| SCEN-2026-002 | DCSync Directory Replication Credential Access | CRITICAL | TA0006/T1003.006 |
| SCEN-2026-003 | PsExec Lateral Movement via SMB | HIGH | TA0008/T1021.002 |
| SCEN-2026-004 | WMI Lateral Movement via Remote Execution | HIGH | TA0008/T1047 |
| SCEN-2026-005 | Registry Run Key and Scheduled Task Persistence | MEDIUM | TA0003/T1547.001 |
| SCEN-2026-006 | Malicious Windows Service Creation for Persistence | HIGH | TA0003/T1543.003 |
| SCEN-2026-007 | Unsigned DLL Sideloading via Trusted Application | HIGH | TA0005/T1574.002 |
| SCEN-2026-008 | Data Exfiltration via PowerShell Archive and Transfer | HIGH | TA0010/T1048 |
| SCEN-2026-009 | Ransomware Staging via Shadow Copy Deletion and Mass File Rename | CRITICAL | TA0040/T1490 |
| SCEN-2026-010 | Macro-Enabled Document Initial Access and Payload Drop | HIGH | TA0001/T1566.001 |

Số bước mỗi kịch bản từ 3 đến 5. Tất cả kịch bản được lưu trữ trong `scenarios/<category>/` dưới dạng YAML đã được kiểm chứng.

---

## Kiểm thử

```bash
make test          # uv run pytest -q
uv run pytest -q   # same
uv run pytest -v tests/test_acceptance.py   # acceptance tests only
```

Bộ test có **146 test pass, 2 skipped** (2 bị skip là các integration test Neo4j, được khóa bởi `FUTURESCOPE_NEO4J_TEST=1`). Các assertion chấp nhận chính được bộ test chứng minh:

| Test | Xác nhận |
|------|----------|
| `test_true_positive_full_scenario` | `sample_data/acceptance/true_positive.jsonl` → SCEN-2026-001 proximity == 1.0 trên HR_User_PC |
| `test_partial_scenario_proximity` | `sample_data/acceptance/partial.jsonl` → SCEN-2026-001 proximity == 0.6 (3/5 bước) |
| `test_benign_does_not_fire` | `sample_data/acceptance/benign.jsonl` → không phát hiện nào ≥ 0.30 (bảo vệ FP) |
| `test_temporal_window_violation_is_partial_not_full` | Vi phạm thời gian → SCEN-2026-001 proximity == 0.8 (bước 5 bị chặn) |
| `test_spatial_constraint_suppresses_detection` | Host zone DMZ → SCEN-2026-001 không có trong phát hiện |
| `test_demo_feed_has_multiple_ranked_detections` | demo.jsonl → SCEN-2026-001 tại 1.0, SCEN-2026-009 tại 0.75 |

Xem [docs/CONTRIBUTING.vi.md](CONTRIBUTING.md) để biết quy trình làm việc phát triển.

---

## Chạy với Docker (toàn bộ stack) / Backend Neo4j Tùy chọn

### Toàn bộ stack đóng gói container

```bash
make up    # docker compose up -d --build — app + Neo4j, cả hai đều khỏe mạnh
make down  # docker compose down — named volumes vẫn giữ lại
make logs  # docker compose logs -f app
```

Cấu hình compose khởi động hai service trên mạng bridge `futurescope` chuyên dụng:

- **app** (http://localhost:8000) — FastAPI + dashboard, được build từ `Dockerfile` (Python 3.14, uv), `FUTURESCOPE_BACKEND=neo4j`, phụ thuộc vào Neo4j khỏe mạnh, `restart: unless-stopped`.
- **neo4j** (http://localhost:7474 trình duyệt, cổng bolt 7687) — Neo4j 5.26, named volumes `neo4j_data`/`neo4j_logs` để lưu trữ dữ liệu bền vững, thông tin đăng nhập `neo4j`/`futurescope`, `restart: unless-stopped`.

`GET http://localhost:8000/api/detections` trả về các phát hiện được tính qua backend Neo4j (đã xác minh: SCEN-2026-001 @ 1.0, SCEN-2026-009 @ 0.75).

### Neo4j trong Docker, engine cục bộ

```bash
make neo4j-local
```

Lệnh này khởi động chỉ service neo4j trong Docker (`docker compose up -d neo4j`) và chạy engine/demo cục bộ kết nối vào đó (`FUTURESCOPE_BACKEND=neo4j NEO4J_URI=bolt://localhost:7687 uv run --extra neo4j python -m futurescope.demo`). Đặt `pipeline._select_backend()` để khởi tạo `Neo4jBackend` thay vì `NetworkXBackend` mặc định. Kết quả khớp kịch bản, tính điểm, và API là giống hệt nhau — chỉ có lớp lưu trữ đồ thị thay đổi.

Để cài đặt driver Neo4j cục bộ:

```bash
uv sync --extra neo4j
```

Bộ test mặc định **không bao giờ yêu cầu Neo4j**. Hai integration test opt-in nằm trong `tests/test_neo4j_backend.py` và bị bỏ qua trừ khi `FUTURESCOPE_NEO4J_TEST=1`.

---

## Thêm Kịch bản

Xem [docs/SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) để biết tham chiếu lược đồ đầy đủ, các dạng toán tử, ngữ nghĩa `temporal_link`, và danh sách kiểm tra từng bước để thêm kịch bản mới vào thư viện.

---

## Seam Giai đoạn 2 (đã tài liệu hóa, CHƯA triển khai)

Engine Giai đoạn 1 hoàn toàn tất định và không dùng AI. Seam Giai đoạn 2 được xác định để điểm tích hợp không còn mơ hồ.

**Ý định:** Một thành phần LLM trong tương lai đọc thư viện kịch bản hiện có và tô-pô để tổng hợp *kịch bản đột biến* — các tệp YAML hợp lệ theo lược đồ đại diện cho các biến thể tấn công mới hoặc đã tiến hóa. Các tệp tổng hợp này được tiêm vào trước bộ tải YAML với **không thay đổi gì trong engine**. Pipeline kiểm chứng, khớp, tính điểm, và API tất định chạy không thay đổi trên các kịch bản được tổng hợp y như trên các kịch bản được viết tay.

**Lý do thiết kế này:** Giữ LLM ngoài hot path có nghĩa là kết quả phát hiện luôn hoàn toàn có thể tái tạo với cùng nhật ký và tệp kịch bản. LLM làm phong phú thêm thư viện kịch bản ngoại tuyến; engine tiêu thụ nó là stateless và có thể kiểm toán.

Xem [docs/ARCHITECTURE.vi.md](ARCHITECTURE.md) để biết chi tiết seam Giai đoạn 2.

---

## Những Gì Không Phải Mục tiêu (Giai đoạn 1)

Không có kịch bản LLM/AI/generative; không có auth/multi-tenancy/RBAC; không có lưu trữ lịch sử phát hiện (kết quả được tính lại mỗi lần chạy); không có nạp dữ liệu thời gian thực/streaming (chỉ batch); không có chiến lược tính điểm có thể cắm thay thế (một công thức prefix); không có PDF/báo cáo; không có trực quan hóa đồ thị lực theo thời gian thực (chỉ bảng kết quả); không có connector SIEM thật; Neo4j không bao giờ được yêu cầu bởi unit test.

---

## Tài liệu

| Tài liệu | Mô tả |
|----------|-------|
| [docs/EXPLAINER.vi.md](EXPLAINER.md) | 🧸 Giải thích đơn giản (ELI5): cách hoạt động + cách thêm kịch bản |
| [docs/ARCHITECTURE.vi.md](ARCHITECTURE.md) | Các giai đoạn pipeline, trừu tượng hóa GraphBackend, luồng dữ liệu, quyết định thiết kế, seam Giai đoạn 2 |
| [docs/ENGINE.vi.md](ENGINE.md) | Thuật toán khớp, công thức tính điểm, toán tử tiêu chí, ví dụ minh họa |
| [docs/DATA_MODEL.vi.md](DATA_MODEL.md) | Lược đồ sự kiện nhật ký, NormalizedEvent, mô hình nút/cạnh đồ thị, tô-pô |
| [docs/API.vi.md](API.md) | Tham chiếu endpoint REST, ví dụ phản hồi, ví dụ curl |
| [docs/SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) | Tham chiếu lược đồ YAML kịch bản, toán tử, cách thêm kịch bản |
| [docs/CONTRIBUTING.vi.md](CONTRIBUTING.md) | Quy trình làm việc phát triển, kỳ vọng TDD, thêm nguồn nhật ký, quy ước commit |
| [CLAUDE.md](../../CLAUDE.md) | Hướng dẫn trợ lý AI khi làm việc trong codebase này |
