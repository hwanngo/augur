[English](../en/ENGINE.md) | **Tiếng Việt**

# Augur — Engine Khớp và Chấm Điểm

Tài liệu này đi sâu vào `engine/criteria.py`, `engine/matcher.py`, và `engine/scoring.py`. Nội dung bao gồm khái niệm phần tử được khớp, tất cả các toán tử tiêu chí, thuật toán tiền tố hợp lệ dài nhất từng bước, các bảo đảm tính xác định, công thức proximity kèm ví dụ minh họa, quy tắc xếp hạng, và dấu vết khớp true-positive của SCEN-2026-001.

Liên quan: [ARCHITECTURE.vi.md](ARCHITECTURE.md) | [SCENARIO_FORMAT.vi.md](SCENARIO_FORMAT.md) | [DATA_MODEL.vi.md](DATA_MODEL.md)

---

## Phần Tử Được Khớp

Mỗi bước trong một scenario khớp đúng một *phần tử* đồ thị. Một phần tử là hoặc một node hoặc một cạnh, tùy thuộc vào loại bước. Cả hai đều hiển thị hai thuộc tính dẫn xuất được engine sử dụng: một `timestamp` và một `host` được phân giải.

| Loại bước | Cái gì khớp | Nguồn `timestamp` | Nguồn `host` |
|-----------|------------|-------------------|--------------|
| Bước Process | `ProcessNode` | `ProcessNode.timestamp` (timestamp sự kiện của bản ghi EID 1) | `backend.host_of(node.id)` qua cạnh `RUNS_ON` |
| Bước File | `FileNode` | `FileNode.timestamp` (timestamp sự kiện của bản ghi EID 7) | `backend.host_of(node.id)` qua cạnh `LOADED` đến → tiến trình → `RUNS_ON` |
| Bước Behavior | Cạnh `EXHIBITED` | `Edge.timestamp` | host của tiến trình nguồn của cạnh |

Một bước được coi là **behavior step** khi `matching_criteria` của nó chứa bất kỳ khóa behavior nào: `TargetProcess`, `GrantedAccess`, hoặc `Behavior_Markers`. Trong trường hợp này engine:

1. Tìm các `ProcessNode` ứng viên có các thuộc tính node không phải behavior thỏa mãn các tiêu chí.
2. Với mỗi tiến trình như vậy, duyệt qua các cạnh `EXHIBITED` và kiểm tra `attrs` của cạnh với các khóa behavior.
3. Mỗi cặp `(process, EXHIBITED_edge)` khớp trở thành một `Candidate` với ID tổng hợp `{proc_id}|EXH|{i}`.

---

## Các Toán Tử Tiêu Chí (`engine/criteria.py`)

### `match_value(criterion, actual)`

| Dạng tiêu chí | Ngữ nghĩa |
|---------------|-----------|
| Vô hướng theo nghĩa đen (`"lsass.exe"`, `false`, `42`) | `actual == criterion` |
| `{"regex": "<pattern>"}` | `re.search(pattern, str(actual)) is not None` — regex được kiểm tra hợp lệ khi tải scenario |
| `{"equals": value}` | `actual == value` |
| `{"in": [v1, v2, ...]}` | `actual in [v1, v2, ...]` |
| `{"exists": true/false}` | `(actual is not None) == bool(exists)` |

### `PROCESS_KEY_MAP` — khóa tiêu chí → thuộc tính `ProcessNode`

| Khóa tiêu chí | Thuộc tính node | Mô tả |
|---------------|----------------|-------|
| `ProcessName` | `name` | Tên tệp của image tiến trình |
| `ProcessPath` | `path` | Đường dẫn thực thi đầy đủ |
| `CommandLine` | `command_line` | Chuỗi command line đầy đủ |
| `ParentProcessName` | `parent_process_name` | Tên tệp image của tiến trình cha |
| `IntegrityLevel` | `integrity_level` | Ví dụ `High`, `System` |
| `ProcessGuid` | `id` | ID node đồ thị nội bộ (= `process_guid` từ log) |

### `FILE_KEY_MAP` — khóa tiêu chí → thuộc tính `FileNode`

| Khóa tiêu chí | Thuộc tính node | Mô tả |
|---------------|----------------|-------|
| `Extension` | `extension` | Viết thường, có dấu chấm đầu (ví dụ `.dll`) |
| `IsSigned` | `is_signed` | Boolean |
| `IsInjected` | `is_injected` | Boolean |
| `ApiHookingDetected` | `api_hooking_detected` | Boolean |
| `FileName` | `name` | Tên tệp không kèm đường dẫn |
| `Path` | `path` | Đường dẫn tệp đầy đủ |
| `SignatureVendor` | `signature_vendor` | Ví dụ `Microsoft Windows` |

### `BEHAVIOR_KEYS` — khóa tiêu chí → thuộc tính cạnh `EXHIBITED`

| Khóa tiêu chí | Thuộc tính cạnh | Logic khớp |
|---------------|----------------|-----------|
| `TargetProcess` | `target` | `match_value(criterion, edge.attrs["target"])` |
| `GrantedAccess` | `granted_access` | `match_value(criterion, edge.attrs["granted_access"])` |
| `Behavior_Markers` | `behavior` | `edge.attrs["behavior"] in criterion` (kiểm tra thành viên danh sách) |

`is_behavior_step(criteria)` trả về `True` nếu có bất kỳ khóa `BEHAVIOR_KEYS` nào trong dict tiêu chí.

### `node_matches(node, criteria)`

Duyệt qua tất cả các khóa tiêu chí trừ `Node_Type` và các khóa behavior. Với mỗi khóa, tra cứu trong key map thích hợp, đọc thuộc tính node, và gọi `match_value`. Trả về `False` khi thất bại đầu tiên; `True` nếu tất cả đều vượt qua. Các khóa không tìm thấy trong key map khiến node thất bại (trả về `False`).

---

## Thuật Toán Tiền Tố Hợp Lệ Dài Nhất

Được triển khai trong `engine/matcher.py::match_scenario(scenario, backend)`.

### Các cổng áp dụng tại mỗi bước

Đối với bước 1 (bước neo):
- **Cổng loại node:** `find_nodes(node_type, predicate)` — chỉ các node thuộc loại đúng.
- **Cổng tiêu chí:** `node_matches(node, criteria)` — tất cả tiêu chí không phải behavior phải vượt qua.
- **Cổng không gian:** `_spatial_ok(host, spatial_constraints)`:
  - `host` không được là `None` và `host.zone` không được là `Zone.Unknown`.
  - `host.zone.value` phải nằm trong `spatial_constraints.applicable_zones`.
  - Nếu `critical_assets_only=True`, `host.criticality` phải bằng `Criticality.CRITICAL`.

Đối với các bước 2..N (mở rộng chuỗi):
- Cả ba cổng trên đều áp dụng cho phần tử ứng viên.
- **Cổng thời gian:** `_temporal_ok(prev_ts, cand_ts, step)`:
  - `cand_ts >= prev_ts` (thứ tự tiến nghiêm ngặt).
  - `prev_ts + min_delta <= cand_ts <= prev_ts + max_delta`.
- **Cổng phạm vi liên kết:** `_link_ok(prev_candidate, cand, scope)`:
  - `same_host`: `prev.host.hostname.lower() == cand.host.hostname.lower()`.
  - `cross_host`: hostname khác nhau.
  - `any`: không có ràng buộc.

### Thuật toán từng bước

```
1. Pre-compute candidate sets:
   cands[step_id] = _find_candidates(scenario, step, backend)
   for each step in scenario.

   _find_candidates applies the spatial gate and returns candidates
   sorted by (timestamp, element_id).

2. If cands[step 1] is empty → return (0, []).

3. For each anchor in cands[step 1]:
   Call extend(idx=1, prev=anchor, chain=[anchor])

4. extend(idx, prev, chain):
   a. If len(chain) > best[0]: best = (len(chain), copy(chain))
   b. If idx >= len(steps): return
   c. For each cand in cands[steps[idx].step_id]:
      - if not _temporal_ok(prev.timestamp, cand.timestamp, steps[idx]): skip
      - if not _link_ok(prev, cand, steps[idx].temporal_link.link_scope): skip
      - chain.append(cand)
      - extend(idx+1, cand, chain)   # recurse
      - chain.pop()

5. Return best = (matched_len, chain).
```

**Thuộc tính chính:** `best` được cập nhật bên trong đệ quy ở mỗi độ sâu, không chỉ ở các lá. Điều này có nghĩa là nếu bước 3 khớp nhưng bước 4 không khớp (với bất kỳ ứng viên nào), hàm báo cáo đúng độ dài 3 thay vì 0.

**Các sự kiện không liên quan ở giữa được cho phép.** Thuật toán là tìm kiếm chuỗi con, không phải tìm kiếm cửa sổ liên tục. Các sự kiện trên cùng host giữa hai bước được khớp không phá vỡ chuỗi.

---

## Bảo Đảm Tính Xác Định

1. `_find_candidates()` trả về các ứng viên được sắp xếp theo `(timestamp, element_id)`. Cả `NetworkXBackend.find_nodes()` và `NetworkXBackend.edges_from()` đều sắp xếp kết quả đầu ra.
2. `extend()` duyệt qua các danh sách ứng viên đã sắp xếp theo thứ tự cố định (không có lặp set/dict trên các thứ tự không xác định).
3. `best` được cập nhật với `>` (lớn hơn nghiêm ngặt), do đó khi hòa ở cùng độ sâu, ứng viên được gặp đầu tiên trong thứ tự đã sắp xếp sẽ thắng.
4. Không có đọc thời gian thực, không có tính ngẫu nhiên, không có thứ tự lặp phụ thuộc hash trong đường dẫn hot path.
5. `rank()` sử dụng khóa sắp xếp ổn định `(-proximity, -severity_rank, -latest_ts_epoch)` — tất cả là số thực, không so sánh chuỗi.

Với cùng tệp đầu vào và cùng `scenarios/*.yaml`, đầu ra có thể tái tạo từng byte.

---

## Công Thức Proximity

```
proximity = round(matched_prefix_length / total_steps, 4)
```

- `matched_prefix_length` là độ dài của tiền tố hợp lệ liên tục dài nhất của các bước bắt đầu từ bước 1.
- `total_steps` là `len(scenario.attack_sequence_flow.steps)`.
- Tiền tố phải liên tục: nếu bước k thất bại, các bước k+1..N không thể đóng góp ngay cả khi có sự kiện khớp.

### Ví dụ minh họa: 3/5 bước được khớp

Scenario SCEN-2026-001 có 5 bước. Giả sử `sample_data/acceptance/partial_detection.jsonl` cung cấp bước 1, 2, 3 nhưng không có bước 4 hoặc 5.

```
Step 1: Suspicious_Process_Spawn — Candidate found on HR_User_PC (User_Endpoint, spatial OK)
Step 2: Child_Process_From_Dropper — Candidate found within 30s on HR_User_PC (same_host, temporal OK)
Step 3: Malicious_DLL_Load — File candidate found within 60s on HR_User_PC (same_host, temporal OK)
Step 4: API_Hooking — No FileNode with api_hooking_detected=True in window → extend() finds nothing
        best stays at (3, [cand1, cand2, cand3])
Step 5: not reached (idx out of bounds already)

matched_len = 3
proximity = round(3/5, 4) = 0.6
```

Điều này được xác nhận bởi acceptance test: `test_partial_scenario_proximity` khẳng định `proximity == 0.6`.

### Ngưỡng báo cáo mặc định

`min_proximity = 0.30` (có thể cấu hình). Một phát hiện chỉ được đưa vào kết quả xếp hạng nếu `proximity >= 0.30 and proximity > 0`.

Ví dụ với số bước khác nhau:
- Scenario 5 bước: cần ≥ 2 bước được khớp (2/5 = 0.40 vượt qua; 1/5 = 0.20 không vượt qua)
- Scenario 4 bước: cần ≥ 2 bước được khớp (2/4 = 0.50 vượt qua; 1/4 = 0.25 không vượt qua)
- Scenario 3 bước: cần ≥ 1 bước được khớp (1/3 ≈ 0.33 vượt qua)

---

## Quy Tắc Xếp Hạng

```python
sorted(kept, key=lambda d: (-d.proximity, -d._severity_rank, -d._latest_ts_epoch))
```

1. **Proximity giảm dần** — phần trăm khớp cao nhất trước.
2. **Severity giảm dần** — CRITICAL (hạng 3) > HIGH (2) > MEDIUM (1) > LOW (0). Được định nghĩa trong `enums.SEVERITY_RANK`.
3. **Sự kiện được khớp gần đây nhất trước** — `_latest_ts_epoch` là Unix timestamp của `timestamp` của phần tử được khớp gần nhất.

Các trường riêng tư của `Detection` (`_latest_ts`, `_latest_ts_epoch`, `_severity_rank`) bị loại bỏ bởi `api/app.py::_public()` trước khi phản hồi được tuần tự hóa thành JSON.

---

## Dấu Vết Khớp True-Positive SCEN-2026-001

Đầu vào: `sample_data/acceptance/demo_multi_os.jsonl` (các sự kiện LSASS-dump trên `HR_User_PC`).

```
Graph after build_graph():
  HostNode  id="hr_user_pc"    zone=User_Endpoint  criticality=MEDIUM
  ProcessNode id="p1"  name="dropper.exe"  path="C:\Users\alice\AppData\Local\Temp\dropper.exe"
                        command_line="powershell -nop -w hidden -enc AAAA"  timestamp=10:00:00
  ProcessNode id="p2"  name="rundll32.exe"  path="C:\Windows\System32\rundll32.exe"  timestamp=10:00:10
  FileNode    id="p2|...|0"  extension=".dll"  is_signed=False  is_injected=True  timestamp=10:00:30
  FileNode    id="p2|...|1"  extension=".dll"  is_signed=False  is_injected=True
                              api_hooking_detected=True  timestamp=10:01:00
  EXHIBITED edge  src=p2  behavior="lsass_access"  target="lsass.exe"
                          granted_access="0x1410"  timestamp=10:02:00

Step 1: Node_Type=Process, ProcessPath={regex:...Temp...exe}, CommandLine={regex:-nop -w hidden}
  find_nodes("Process", predicate):
    p1 matches ProcessPath regex + CommandLine regex
    p1 host = hr_user_pc → zone=User_Endpoint ∈ applicable_zones → spatial OK
  cands[1] = [Candidate(id="p1", ts=10:00:00, host=hr_user_pc)]

Step 2: Node_Type=Process, ProcessName={in:["rundll32.exe","regsvr32.exe"]}
        temporal_link: same_host, max=30s
  cands[2] = [Candidate(id="p2", ts=10:00:10, host=hr_user_pc)]
  extend from p1 (ts=10:00:00):
    p2: temporal_ok? 10:00:10 - 10:00:00 = 10s ≤ 30s ✓
    p2: link_ok? same_host hr_user_pc == hr_user_pc ✓
    chain = [p1, p2]  best=(2,[p1,p2])

Step 3: Node_Type=File, Extension=".dll", IsSigned=false, IsInjected=true
        temporal_link: same_host, max=60s
  cands[3] = [Candidate(id="p2|...|0", ts=10:00:30, host=hr_user_pc)]
  extend from p2 (ts=10:00:10):
    file|0: temporal_ok? 10:00:30 - 10:00:10 = 20s ≤ 60s ✓
    file|0: link_ok? hr_user_pc == hr_user_pc ✓
    chain = [p1, p2, file|0]  best=(3,[...])

Step 4: Node_Type=File, ApiHookingDetected=true
        temporal_link: same_host, max=120s
  cands[4] = [Candidate(id="p2|...|1", ts=10:01:00, host=hr_user_pc)]
  extend from file|0 (ts=10:00:30):
    file|1: temporal_ok? 10:01:00 - 10:00:30 = 30s ≤ 120s ✓
    file|1: link_ok? same_host ✓
    chain = [p1, p2, file|0, file|1]  best=(4,[...])

Step 5: Node_Type=Process, TargetProcess="lsass.exe", GrantedAccess="0x1410"
        (behavior step) temporal_link: same_host, max=300s
  EXHIBITED edge on p2: behavior="lsass_access", target="lsass.exe", granted_access="0x1410"
  cands[5] = [Candidate(id="p2|EXH|0", ts=10:02:00, host=hr_user_pc)]
  extend from file|1 (ts=10:01:00):
    exh|0: temporal_ok? 10:02:00 - 10:01:00 = 60s ≤ 300s ✓
    exh|0: link_ok? same_host ✓
    chain = [p1, p2, file|0, file|1, exh|0]  best=(5,[...])

Result: matched_len=5, proximity = 5/5 = 1.0 (CRITICAL)
        affected_hosts = ["HR_User_PC"]
        affected_zones = ["User_Endpoint"]
```
