[English](../en/EXPLAINER.md) | **Tiếng Việt**

# Augur — Giải thích Đơn giản (ELI5)

Một chuyến tham quan thân thiện, dễ hiểu về những gì Augur làm, cách nó hoạt động, và cách thêm kịch bản tấn công của riêng bạn. Để xem các tài liệu tham chiếu kỹ thuật chuyên sâu, hãy xem [ARCHITECTURE.md](ARCHITECTURE.md), [ENGINE.md](ENGINE.md), [DATA_MODEL.md](DATA_MODEL.md), [API.md](API.md), và [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md).

---

## Ý tưởng cốt lõi

Hãy tưởng tượng một bảo vệ cầm trên tay **một cuốn sách "kịch bản của tên trộm."** Mỗi kịch bản ghi: *"Tên trộm thường làm 5 việc này theo thứ tự — đầu tiên thử lắc cửa sau, rồi cắt dây báo động, rồi phá két sắt…"*

Augur chính là người bảo vệ đó. Nó theo dõi hoạt động máy tính của bạn (nhật ký) và liên tục hỏi: *"Những gì đang xảy ra ngay lúc này có khớp với kịch bản nào trong sách không — và tên trộm đã đi được bao nhiêu bước rồi?"*

Nó **không** kêu "CẢNH BÁO!" ầm ĩ với mọi tiếng động nhỏ. Nó nói: *"Này — 3 trong số 5 bước của kịch bản 'Đánh Cắp Mật Khẩu' vừa xảy ra trên máy tính HR. Đó là 60% đường đến thảm họa. Đây là câu truy vấn chính xác để bạn đi kiểm tra."*

Không AI, không phỏng đoán — chỉ là khớp mẫu cẩn thận, đáng tin cậy.

---

## Kịch bản so với dữ liệu mẫu — hai nửa của hệ thống

Người ta thường nhầm lẫn hai thứ này, vì vậy hãy làm rõ ngay. Chúng là hai thành phần mà engine kết hợp lại:

- **Kịch bản là *mẫu bạn săn tìm*** — "tờ truy nã" / kịch bản. Nó mô tả một cuộc tấn công *trông như thế nào* (quy tắc, bước, thời gian, thứ tự). Nó **không chứa sự kiện thực**. Nằm trong `scenarios/<category>/*.yaml` — thư viện hiện có **104 kịch bản** trên 10 danh mục ATT&CK.
- **Dữ liệu mẫu là *các sự kiện thực tế để tìm kiếm qua*** — "đoạn phim camera an ninh". Đó là các bản ghi nhật ký ví dụ về những thứ đã *xảy ra*. Nằm trong `sample_data/*.jsonl`. Trong môi trường thực tế, nó được thay thế bằng nhật ký **thực** từ SIEM/EDR của bạn.

Engine trượt từng kịch bản qua dữ liệu và hỏi *"bao nhiêu phần của kịch bản này thực sự xuất hiện trong đoạn phim?"* → một phát hiện với proximity %.

```
SCENARIO (rule)              +     DATA (events)                →   DETECTION
"temp .exe → rundll32              "10:00 dropper.exe ran            "SCEN-2026-001
 → unsigned DLL → LSASS"            on HR_User_PC…"                    matched 5/5 = 100%"
```

| | Kịch bản | Dữ liệu mẫu |
|---|----------|-------------|
| Nằm trong | `scenarios/*.yaml` | `sample_data/*.jsonl` |
| Định dạng | YAML (một định nghĩa) | JSON Lines (một sự kiện mỗi dòng) |
| Chứa | *quy tắc/tiêu chí* + cửa sổ thời gian + thứ tự + zone | *sự kiện*: một tiến trình chạy trên một host vào một thời điểm |
| Trả lời | "**Cái gì** trông như thế nào trong cuộc tấn công này?" | "**Điều gì đã thực sự xảy ra** trên các máy?" |
| Trong thực tế | thư viện có thể tái sử dụng, xây dựng một lần | được thay thế bằng nhật ký **thực** của bạn |
| Bạn… | săn tìm **cho** những thứ này | săn tìm **qua** cái này |

**Ví dụ cụ thể.** Kịch bản nói (quy tắc trừu tượng):

```yaml
- step_id: 1
  matching_criteria:
    Node_Type: "Process"
    ProcessPath: { regex: '^C:\\Users\\.*\\AppData\\Local\\Temp\\.*\.exe$' }
```

…và một dòng dữ liệu mẫu *thỏa mãn* quy tắc đó (một sự kiện cụ thể):

```json
{"timestamp": "2026-05-01T10:00:00+00:00", "event_id": 1, "host": "HR_User_PC", "process_name": "dropper.exe", "process_path": "C:\\Users\\alice\\AppData\\Local\\Temp\\dropper.exe"}
```

→ bước 1 **khớp**.

### Tại sao có nhiều tệp dữ liệu mẫu

Các tệp trong `sample_data/` không phải là một bản demo lớn duy nhất — mỗi tệp là **một trường hợp kiểm thử được thiết kế có chủ đích** nhằm chứng minh engine hoạt động đúng:

| Tệp | Mục đích thiết kế |
|------|----------------------------|
| `full_detection.jsonl` | một cuộc tấn công hoàn chỉnh → kịch bản khớp **100%** |
| `partial_detection.jsonl` | chỉ 3 trong 5 bước đầu → **60%** |
| `no_detection_benign.jsonl` | hoạt động văn phòng bình thường (Chrome, DLL có ký) → **không phát hiện** (không báo động sai) |
| `no_detection_temporal_gap.jsonl` | bước cuối xảy ra quá muộn → chuỗi **dừng ở 80%** (chứng minh cửa sổ thời gian hoạt động) |
| `no_detection_wrong_zone.jsonl` | cùng cuộc tấn công trên máy sai zone → **bị chặn** (chứng minh ràng buộc vị trí hoạt động) |
| `demo_multi_os.jsonl` | một hỗn hợp thực tế (tấn công thực + ransomware + nhiễu lành tính) → những gì `make demo` hiển thị |
| `enterprise_day.jsonl` | một ngày SOC thực tế ~2k sự kiện: 11 cuộc tấn công được cài sẵn trong nhiễu lành tính → những gì `make demo --logs sample_data/corpus/enterprise_day.jsonl` có thể hiển thị |

Vậy **kịch bản là các câu hỏi** ("*cuộc tấn công này* có đang xảy ra không?") và **dữ liệu mẫu đại diện cho nhật ký thực của bạn**, mà các câu hỏi được đặt ra đối với đó. Khi triển khai thực tế, bạn giữ lại các kịch bản và thay dữ liệu mẫu bằng nguồn dữ liệu SIEM/EDR thực của mình.

---

## Cách hoạt động, từng bước

Hãy nghĩ về một dây chuyền sản xuất. Một bản ghi nhật ký đi vào một đầu; một danh sách xếp hạng các phát hiện "uh-oh" đi ra ở đầu kia:

```
raw logs (JSONL) → tidy them up → build a "story graph" → match playbooks → score & rank → show on dashboard
   ingest           normalize        temporal graph          matcher          scoring         API + web
```

1. **Ingest** — đọc tệp nhật ký, một sự kiện mỗi dòng (một chương trình khởi động, một tệp được tải, một hành vi đáng ngờ).
2. **Normalize** — đổi tên các trường lộn xộn thành các trường chuẩn gọn gàng, để các nguồn nhật ký khác nhau cùng nói một ngôn ngữ.
3. **Xây dựng đồ thị** — biến các sự kiện thành một *câu chuyện* được kết nối: chương trình này sinh ra chương trình kia, vốn đã tải DLL này, trên máy tính này, vào thời điểm này. Mỗi kết nối mang theo một **dấu thời gian** — đó là phép màu cho phép chúng ta hỏi "bước 2 có xảy ra *trong vòng 60 giây* kể từ bước 1 không?"
4. **Khớp** — với mỗi kịch bản, duyệt qua các bước theo thứ tự và đếm xem bao nhiêu bước khớp với câu chuyện, đảm bảo **thời gian** (trong cửa sổ không?), **vị trí** (đúng loại máy tính / zone mạng không?), và **thứ tự**.
5. **Tính điểm** — `proximity = số bước khớp ÷ tổng số bước`. 3 trong 5 = **60%**. Sau đó sắp xếp để các kịch bản đáng sợ nhất, đã tiến xa nhất xuất hiện trước.
6. **Hiển thị** — một dashboard web và một JSON API liệt kê các kết quả khớp với các câu truy vấn săn tìm sẵn sàng sao chép.

> Có hai engine có thể lưu trữ "đồ thị câu chuyện": **NetworkX** (trong bộ nhớ, không cần thiết lập — mặc định) hoặc **Neo4j** (cơ sở dữ liệu đồ thị thật, tùy chọn qua Docker). Bạn nhận được kết quả như nhau dù chọn cách nào.

---

## Tại sao lại dùng "proximity %" thay vì chỉ có/không?

Vì các cuộc tấn công diễn ra theo thời gian. Bắt tên trộm *sau khi* két sắt đã mở thì đã quá muộn. Một kịch bản đang ở **40%** là cảnh báo sớm — kẻ tấn công đã bắt đầu nhưng chưa hoàn thành. Con số phần trăm cho bạn biết **chúng đã đi được bao xa trong kill-chain**, để bạn có thể ưu tiên săn tìm các mối đe dọa nguy hiểm nhất, đã tiến xa nhất trước. (Đây cũng là kiểm tra tư thế bảo mật: ngay cả khi không có sự cố đang xảy ra, điểm proximity cũng cho thấy bạn đang bị phơi nhiễm đến mức nào.)

---

## Cách thêm kịch bản mới 🆕

Một kịch bản chỉ là **một tệp YAML** trong thư mục con `scenarios/<category>/` phù hợp. Không cần code — bộ tải tự động nhận mọi tệp `*.yaml` theo cách đệ quy.

**Công thức:**

1. Sao chép một kịch bản hiện có làm điểm khởi đầu:

   ```bash
   cp scenarios/credential_access/lsass_dump.yaml scenarios/credential_access/my_scenario.yaml
   ```

2. Chỉnh sửa bốn phần — **AI/CÁI GÌ**, **Ở ĐÂU**, **KHI NÀO/THỨ TỰ**, **BẰNG CHỨNG**:

   ```yaml
   scenario_metadata:          # WHO/WHAT — the label
     scenario_id: "SCEN-2026-011"      # must be unique
     name: "My New Attack"
     description: "What this catches."
     severity: "HIGH"                  # LOW | MEDIUM | HIGH | CRITICAL
     mitre_mappings:                   # at least one
       - { tactic: "TA0002", technique: "T1059" }

   spatial_constraints:        # WHERE — which computers count
     applicable_zones: ["User_Endpoint"]   # only these network zones
     critical_assets_only: false
     required_log_sources: ["Windows_Sysmon"]

   attack_sequence_flow:       # WHEN/ORDER — the steps, in order
     steps:
       - step_id: 1                      # step 1 has NO temporal_link
         name: "Suspicious_Start"
         matching_criteria:
           Node_Type: "Process"
           ProcessName: { in: ["powershell.exe"] }
       - step_id: 2                      # steps 2+ link back to the previous step
         name: "Bad_Behavior"
         temporal_link: { previous_step: 1, link_scope: same_host, min_time_delta_seconds: 0, max_time_delta_seconds: 120 }
         matching_criteria:
           Node_Type: "Process"
           Behavior_Markers: ["credential_dump"]

   actionable_hunting_outputs: # PROOF — the query an analyst runs
     validation_queries:
       - { engine: "KQL", query: "DeviceProcessEvents | where FileName == 'powershell.exe'" }
   ```

3. Nhớ một vài quy tắc:
   - `step_id` bắt đầu từ **1** và tăng dần **không có khoảng trống**.
   - **Bước 1 không có `temporal_link`**; mọi bước sau đó cần một `temporal_link` trỏ về `previous_step: <id − 1>`.
   - `link_scope` là `same_host` (tất cả trên một máy), `cross_host` (nhảy giữa các máy, ví dụ lateral movement), hoặc `any`.
   - `max_time_delta_seconds` là cửa sổ "phải xảy ra trong vòng X giây kể từ bước trước".

4. Xác thực nó (bộ tải kiểm tra YAML của bạn một cách nghiêm ngặt và chỉ ra đúng trường có vấn đề):

   ```bash
   uv run pytest tests/test_scenario_library.py
   ```

5. *(Tùy chọn, khuyến nghị)* Thêm một tệp nhật ký nhỏ trong `sample_data/` để kích hoạt kịch bản của bạn, cộng với một assertion trong `tests/test_acceptance.py`, để bạn **chứng minh** nó kích hoạt đúng mức proximity mong đợi.

📖 Tài liệu tham chiếu đầy đủ — mọi toán tử khớp (`{regex}`, `{in}`, `{equals}`, `{exists}`), mọi khóa tiêu chí, và ngữ nghĩa `temporal_link` — có trong [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md).

---

## Chạy nhanh (cheat sheet)

```bash
make install   # one-time setup (uv)
make test      # run all tests
make engine    # print detections for the sample data
make demo      # same + open the dashboard at http://127.0.0.1:8000
make up        # full Docker stack (app + Neo4j) at http://localhost:8000
make down      # stop it
```

---

## Các câu hỏi thường gặp

- **Tại sao không dùng AI?** Có chủ đích. Giai đoạn 1 là một nền tảng vững chắc, có thể dự đoán hoàn toàn mà bạn có thể gỡ lỗi và tin tưởng tuyệt đối. Giai đoạn 2 (đã tài liệu hóa, chưa xây dựng) sẽ cho phép một LLM *tự tạo ra các kịch bản mới* dưới dạng YAML — nhưng chúng vẫn sẽ đi qua engine đáng tin cậy tương tự này. Xem [ARCHITECTURE.md](ARCHITECTURE.md).
- **"Behavior marker" là gì?** Một thẻ từ EDR của bạn như `lsass_access` hay `shadow_copy_delete` — viết tắt cho "công cụ bảo mật đã phát hiện hành động nguy hiểm này." Bạn tham chiếu chúng bằng `Behavior_Markers: [...]`.
- **"Zone" là gì?** Một phần của mạng (ví dụ `DMZ`, `User_Endpoint`, `Active_Directory`). Các kịch bản có thể nói "chỉ tính điều này nếu nó xảy ra trong các zone này." Xem [DATA_MODEL.md](DATA_MODEL.md).
- **Nó đọc định dạng nhật ký nào?** JSON Lines — một sự kiện mỗi dòng. Tham chiếu trường trong [DATA_MODEL.md](DATA_MODEL.md).
- **Làm thế nào để đọc kết quả từ code?** Gọi REST API — xem [API.md](API.md).

Quay lại [README dự án](../../README.md).
