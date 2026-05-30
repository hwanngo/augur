[English](../en/CONTRIBUTING.md) | **Tiếng Việt**

# FutureScope — Hướng dẫn đóng góp

Tài liệu này trình bày quy trình phát triển, các yêu cầu về kiểm thử, cách mở rộng thư viện kịch bản, cách thêm nguồn log hoặc behavior marker mới, con đường tùy chọn sử dụng Neo4j, và các quy ước commit.

Liên quan: [SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) | [ARCHITECTURE.vi.md](ARCHITECTURE.md) | [ENGINE.vi.md](ENGINE.md)

---

## Yêu cầu tiên quyết

- **Python 3.14 trở lên** (dự án yêu cầu `>=3.14`)
- **uv** — công cụ quản lý môi trường và phụ thuộc của dự án.

Cài đặt uv (nếu chưa có):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

**Tuyệt đối không dùng `pip` trực tiếp hay `python -m venv`** cho dự án này. Tất cả thao tác môi trường đều thực hiện qua `uv`.

Tùy chọn, cho các quy trình làm việc dựa trên Docker:

- **Docker** với Compose v2 — cho `make up` (toàn bộ stack) hoặc `make neo4j-local` (chỉ Neo4j)

---

## Cài đặt

```bash
git clone <repo>
cd future-scope
make install   # = uv sync: tạo .venv, cài project + dev dependencies
```

`uv sync` đọc `pyproject.toml` và cài đặt:
- Phụ thuộc runtime: `pydantic`, `PyYAML`, `networkx`, `fastapi`, `uvicorn`
- Phụ thuộc dev: `pytest`, `httpx`

Extra `neo4j` KHÔNG được cài theo mặc định: `uv sync --extra neo4j` sẽ bổ sung driver Neo4j.

---

## Chạy kiểm thử

```bash
make test                             # = uv run pytest -q
uv run pytest -q                      # tương tự
uv run pytest -v                      # đầu ra chi tiết
uv run pytest -v tests/test_acceptance.py   # một tệp cụ thể
uv run pytest -k "test_scoring"             # theo từ khóa
```

Kết quả mong đợi: **146 passed, 2 skipped**. 2 bài bị bỏ qua là các bài kiểm thử tích hợp Neo4j (xem bên dưới).

### Yêu cầu TDD

Dự án này tuân theo phương pháp Phát triển Hướng kiểm thử (Test-Driven Development). Trước khi triển khai một tính năng mới:

1. Viết một bài kiểm thử thất bại mô tả hành vi mong đợi.
2. Chạy `uv run pytest -q` và xác nhận rằng bài kiểm thử thất bại vì đúng lý do.
3. Triển khai code tối giản để bài kiểm thử vượt qua.
4. Tái cấu trúc nếu cần; giữ bài kiểm thử luôn xanh.

Các bài kiểm thử chấp nhận trong `tests/test_acceptance.py` là nguồn sự thật cho tính đúng đắn của engine. Không được thay đổi các assertions của chúng để khớp với một triển khai bị lỗi.

---

## Cấu trúc dự án

```
future-scope/
├── pyproject.toml              # metadata package, dependencies, cấu hình pytest
├── Makefile                    # make install | test | engine | demo | neo4j-local | up | down | logs | clean
├── Dockerfile                  # Build image ứng dụng (Python 3.14, uv, extra neo4j)
├── docker-compose.yml          # Toàn bộ stack app + Neo4j 5.26 (named volumes bền vững)
├── src/futurescope/            # toàn bộ mã nguồn
│   ├── enums.py
│   ├── topology/
│   │   ├── network.py
│   │   └── standard_topology.yaml
│   ├── scenarios/
│   │   ├── schema.py
│   │   └── loader.py
│   ├── ingest/jsonl.py
│   ├── normalize/ecs.py
│   ├── graph/
│   │   ├── models.py
│   │   ├── interface.py
│   │   ├── networkx_backend.py
│   │   ├── neo4j_backend.py
│   │   └── builder.py
│   ├── engine/
│   │   ├── criteria.py
│   │   ├── matcher.py
│   │   ├── scoring.py
│   │   └── runner.py
│   ├── pipeline.py
│   ├── api/app.py
│   ├── web/
│   │   ├── index.html
│   │   └── app.js
│   └── demo.py
├── scenarios/                  # 100+ tệp kịch bản *.yaml trên 10 thư mục con danh mục ATT&CK
│   ├── initial_access/         #   ~10 kịch bản mỗi danh mục
│   ├── execution/
│   ├── persistence/
│   ├── privilege_escalation/
│   ├── defense_evasion/
│   ├── credential_access/
│   ├── discovery/
│   ├── lateral_movement/
│   ├── exfiltration/
│   └── impact/
├── sample_data/                # fixture TP/partial theo từng kịch bản (theo danh mục) + enterprise_day.jsonl
├── tests/                      # bộ kiểm thử pytest (phẳng, không có thư mục con)
└── docs/                       # spec, plan, SCENARIO_FORMAT, ARCHITECTURE, ENGINE, DATA_MODEL, API, CONTRIBUTING
```

---

## Cách thêm kịch bản mới

Xem [docs/SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) để tham khảo schema đầy đủ. Danh sách kiểm tra nhanh:

1. **Sao chép** một tệp hiện có trong thư mục con danh mục phù hợp: `cp scenarios/credential_access/lsass_dump.yaml scenarios/credential_access/my_scenario.yaml`
2. **Đặt một `scenario_id` duy nhất**: dùng định dạng `SCEN-YYYY-NNN` trong đó NNN là số thứ tự tiếp theo.
3. **Viết các bước có thứ tự**:
   - Mỗi bước cần có `matching_criteria` bao gồm `Node_Type` (`"Process"` hoặc `"File"`).
   - Các bước 2..N cần có `temporal_link` với `previous_step == step_id - 1`, một `link_scope`, và `max_time_delta_seconds`.
   - Các ID bước phải liên tục từ 1..N (không có khoảng trống).
4. **Thêm ít nhất một ánh xạ MITRE** (`tactic` + `technique`) và ít nhất một `validation_query`.
5. **Kiểm tra**: `uv run pytest tests/test_scenario_library.py` — trình nạp sẽ xác thực tất cả các tệp YAML so với schema pydantic.
6. **Thêm dữ liệu mẫu** nếu kịch bản cần bao phủ kiểm thử chấp nhận:
   - Tạo `sample_data/tp_<id>.jsonl` với các sự kiện kích hoạt tất cả các bước.
   - Thêm một bài kiểm thử vào `tests/test_acceptance.py`.
7. **Chạy toàn bộ bộ kiểm thử**: `make test` — đảm bảo 146+ bài vượt qua, 2 bài bị bỏ qua.

---

## Cách thêm nguồn log mới

Toàn bộ quá trình phân tích sự kiện được tập trung trong `normalize/ecs.py`.

1. **Thêm `event_id` mới** vào `_KIND_BY_EVENT`:
   ```python
   _KIND_BY_EVENT = {1: "process_create", 7: "image_load", "edr": "behavior", "my_id": "my_kind"}
   ```

2. **Thêm các trường mới vào `NormalizedEvent`** nếu nguồn mới giới thiệu các thuộc tính chưa có.

3. **Mở rộng `normalize_event()`** để ánh xạ các trường thô mới sang các trường `NormalizedEvent` cho `kind` mới.

4. **Thêm logic xây dựng đồ thị** trong `graph/builder.py` nếu kind mới tạo ra các loại node hoặc edge mới. Nếu nó tái sử dụng các loại hiện có (ví dụ: một sự kiện process khác), thêm một nhánh trong `build_graph`.

5. **Cập nhật `engine/criteria.py`** các bản đồ key nếu kind mới giới thiệu các thuộc tính cần có thể so khớp trong criteria của kịch bản (`PROCESS_KEY_MAP` hoặc `FILE_KEY_MAP`).

6. **Viết kiểm thử**: thêm các bài kiểm thử chuẩn hóa trong `tests/test_normalize.py` và các bài kiểm thử builder trong `tests/test_builder.py`.

---

## Cách thêm Behavior Marker mới

Các sự kiện behavior từ EDR được ánh xạ thành các edge tự vòng `EXHIBITED` trên các `ProcessNode`. Thuộc tính edge `behavior` mang một thẻ chuỗi (ví dụ: `"lsass_access"`, `"shadow_copy_delete"`).

Để thêm một behavior marker mới:

1. **Thêm các sự kiện mẫu** sử dụng chuỗi behavior mới vào tệp `sample_data/*.jsonl` liên quan.
2. **Tham chiếu nó trong một kịch bản** bằng cách dùng `Behavior_Markers: ["my_new_behavior"]` trong `matching_criteria` của một bước.
3. Không cần thay đổi code trừ khi bạn muốn thêm một **criterion key mới** ngoài `Behavior_Markers`, `TargetProcess`, và `GrantedAccess`. Nếu cần key mới:
   - Thêm nó vào `BEHAVIOR_KEYS` trong `engine/criteria.py`.
   - Thêm logic so khớp vào `behavior_edge_matches()`.
   - Cập nhật [docs/SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md).

---

## Quy trình làm việc Docker và Backend Neo4j tùy chọn

### Toàn bộ stack đóng gói container (app + Neo4j)

```bash
make up    # docker compose up -d --build — build image app, khởi động app + neo4j
make down  # docker compose down — dừng container, named volumes vẫn giữ lại
make logs  # docker compose logs -f app — xem log app
```

Cấu hình compose khởi động hai service trên mạng bridge `futurescope` chuyên dụng:

- **app** — FastAPI + dashboard tại **http://localhost:8000**, được build từ `Dockerfile` (Python 3.14, uv, extra `neo4j`), cấu hình với `FUTURESCOPE_BACKEND=neo4j` và `NEO4J_URI=bolt://neo4j:7687`, phụ thuộc vào Neo4j khỏe mạnh.
- **neo4j** — Neo4j 5.26 tại cổng 7474 (trình duyệt) + 7687 (Bolt), named volumes `neo4j_data`/`neo4j_logs` để lưu trữ dữ liệu bền vững, thông tin đăng nhập `neo4j`/`futurescope`.

Named volumes đảm bảo dữ liệu đồ thị tồn tại qua các chu kỳ `down`/`up`. Chỉ dùng `docker compose down -v` khi muốn xóa dữ liệu.

### Neo4j trong Docker, engine chạy cục bộ

```bash
# Cài đặt driver Neo4j cục bộ
uv sync --extra neo4j

# Khởi động chỉ Neo4j trong Docker, chạy demo cục bộ kết nối vào đó
make neo4j-local
# Tương đương với:
# docker compose up -d neo4j
# FUTURESCOPE_BACKEND=neo4j NEO4J_URI=bolt://localhost:7687 uv run --extra neo4j python -m futurescope.demo
```

Mặc định kết nối Neo4j: `bolt://localhost:7687`, user `neo4j`, password `futurescope` (như được cấu hình trong `docker-compose.yml`). Ghi đè bằng các biến môi trường `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`.

### Chạy các bài kiểm thử tích hợp Neo4j

```bash
# Khi Neo4j đang chạy:
FUTURESCOPE_NEO4J_TEST=1 uv run pytest tests/test_neo4j_backend.py -v
```

Hai bài kiểm thử này bị bỏ qua trong tất cả các ngữ cảnh khác. Chúng không bao giờ được thêm vào lần chạy `make test` mặc định.

---

## Quy ước commit

Dự án này sử dụng [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope tùy chọn>): <mô tả ngắn>

[nội dung tùy chọn]
```

Các type được dùng trong repository này:

| Type | Khi nào sử dụng |
|------|----------------|
| `feat` | Tính năng mới hoặc kịch bản mới |
| `fix` | Sửa lỗi |
| `test` | Thêm hoặc sửa kiểm thử |
| `refactor` | Tái cấu trúc code mà không thay đổi hành vi |
| `docs` | Chỉ thay đổi tài liệu |
| `chore` | Script build, CI, công cụ |

Ví dụ:

```
feat(engine): add cross_host link_scope support to matcher
fix(normalize): handle missing is_injected field in EID 7 events
test(acceptance): add spatial_violation acceptance case
docs: add ENGINE.md deep-dive for matching algorithm
chore: bump pydantic to 2.13.4
```

Giữ mô tả ngắn dưới 72 ký tự. Dùng phần nội dung để giải thích *lý do* thay đổi được thực hiện.

---

## Ghi chú về chất lượng code

- **Các model Pydantic** (`scenarios/schema.py`, `topology/network.py`): tất cả đều dùng `ConfigDict(extra="forbid")`. Không được thay đổi thành `extra="allow"`.
- **Các node đồ thị** (`graph/models.py`): các đối tượng `@dataclass` thuần túy. Giữ chúng là dataclass — quá trình tuần tự hóa `asdict()` trong `api/app.py` phụ thuộc vào điều này.
- **Giá trị chuỗi Enum**: `Zone`, `Severity`, `Criticality`, `LinkScope` đều là `str, Enum`. Các thuộc tính `.value` của chúng là các chuỗi chuẩn được dùng trong YAML, phản hồi API, và các kiểm tra ràng buộc không gian.
- **Timestamps**: luôn là các đối tượng `datetime` (có nhận thức múi giờ). Không bao giờ so sánh hoặc sắp xếp các chuỗi ISO thô.
- **Không dùng `print()` trong code thư viện**: chỉ `demo.py` mới in ra stdout.
- **Đặt tên tệp kiểm thử**: phẳng trong `tests/`, có tiền tố `test_`. Không có thư mục con.
