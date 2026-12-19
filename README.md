# simplePCI

simplePCI 是輕量級 PCI/PCIe Configuration Space 解析與操作工具，以 Python 透過 Linux sysfs 讀取裝置設定空間，適合 PCIe/NVMe 測試與除錯。零相依、單一檔案即可執行。

本專案定位為實用除錯工具：讀取與解析為唯讀操作；寫入與 reset 操作會實際改變硬體狀態，使用前請先閱讀「安全與限制」。

## 功能特色

- 讀取並解析 PCI/PCIe Header（Vendor/Device、Command/Status、BAR、Subsystem、Interrupt 等欄位），依 Header Type 分流 Type 0（endpoint）與 Type 1（bridge）欄位，BAR 附 Memory/IO、32/64-bit、prefetchable 簡易解碼（64-bit Memory BAR 會與下一個 BAR 合併為單一條目，顯示合併後的 64-bit 位址），Class Code 附基本分類名稱
- 走訪並列出標準 Capabilities List，顯示各 Cap 的 offset、ID 與名稱，並逐項解碼：PCI Express（Device/Link/Slot/Root 暫存器與 Version 2 區塊，含 Link Status 2 的 8/16/32 GT/s Equalization 位元）、Power Management（PMC/PMCSR、電源狀態、PME 支援狀態、Aux 電流換算）、MSI（64-bit 位址合併、Multiple Message 計數、Extended Message Data 32-bit、Mask/Pending 位元）、MSI-X（Table Size、Function Mask、Table/PBA Offset 與 BIR）、VPD（Address/Flag、Data）、Bridge Subsystem Vendor ID、Advanced Features、Vendor Specific（長度與 payload）、PCI-X、AGP、SATA、Slot Identification、Debug Port、HyperTransport（subtype）、Enhanced Allocation（entries）、Flattening Portal Bridge；其餘標準 Cap 以 raw dwords 呈現，不靜默丟棄
- 走訪 PCIe Extended Capabilities（offset 0x100 起），顯示各 Extended Cap 的 offset、ID、版本與名稱，並逐項解碼關鍵欄位：AER（錯誤名稱、Mask/Severity、Header Log、Root Error Status、Error Source Identification，另附錯誤摘要判讀：目前有無錯誤、active/fatal/non-fatal 分類、First Error Pointer）、ACS、SR-IOV（VF BAR 64-bit 配對）、Resizable BAR 與 VF Resizable BAR、Secondary PCIe、DPC、L1 PM Substates、VC/VC2（per-VC Resource）、DSN（EUI-64 序號）、Power Budgeting、ARI、ATS、PRI、PASID、Multicast、DPA、TPH（ST Table）、LTR（延遲 ns 換算）、PTM、FRS Queueing、Readiness Time Reporting、Data Link Feature、Physical Layer 16/32 GT/s（含 retimer parity mismatch lane）、Lane Margining（逐 lane Control/Status）、Hierarchy ID、NPEM、Alternate Protocol、SFI、DOE、IDE、DVSEC/VSEC（Vendor/ID/payload）、RCECEA、RCRB、MR-IOV、MFVC、RCLD、RCILC、PMUX、LN Requester；其餘 Extended Cap 以 raw dwords 呈現
- 健康摘要（`--summary` 與 dump 尾段、`--json` 的 `summary` 區段）：Link 目前速度/寬度 vs 能力上限、降速/降寬警告、近似頻寬估算（GB/s，含編碼效率）、AER 錯誤判讀、Device Status 錯誤位元、BAR 清單與位址範圍、parity mismatch 警告
- BAR 完整解碼：64-bit 配對、prefetchable、Expansion ROM BAR（enable 與位址）、Type 1 bridge 的 Memory/Prefetchable/IO 視窗位址範圍；BAR 大小與位址範圍由 Resizable BAR 目前大小或 sysfs `resource` 檔案取得（不做 all-ones sizing probe，不寫入硬體）
- sysfs 系統脈絡：driver 名稱與綁定狀態、IOMMU group、NUMA node、Vendor/Device 名稱（內建輕量廠商表 + 可選 pci.ids 檔案，`--pci-ids` 或環境變數 `SIMPLEPCI_PCI_IDS`）、sysfs link 屬性、BAR resource、power state
- PCI 拓撲樹（`--topology`）：依 sysfs 列出 root → bridge → endpoint 文字樹（父子關係由 sysfs 路徑推導，備援以 bridge secondary/subordinate bus 範圍推斷），附 driver 與 link 降速警告；可加 `-s` 只看子樹，`--json` 輸出巢狀樹
- snapshot/diff（`--snapshot PATH`、`--diff OLD [NEW]`）：把解碼結果、摘要與 sysfs 脈絡存成 JSON 快照，diff 指出 Cap/Link/BAR/AER 變化（Cap 以 id+offset 對齊）；`--diff OLD -s BDF` 可與目前裝置狀態比較
- watch（`--watch --interval SECONDS --count N`）：輪詢 Link Status/AER/Device Status，只在變化時輸出（首筆為 baseline），`--json` 時輸出 JSON lines
- `--json` 結構化輸出：同一份解碼結果輸出為 JSON（device、header、capabilities、extended_capabilities、summary、config_size、warnings，dump 模式另含 system），供腳本處理；與人類可讀輸出共用解碼邏輯，不會出現兩邊數值不一致；`--hexdump` 輸出 config space 十六進位傾印
- 透過 sysfs 直接讀寫 Configuration Space 暫存器（`-w`，支援 1/2/4-byte 寬度，寫入前顯示目標與目前值，寫後 read-back 比對）
- 觸發 PCIe Link Disable，關閉裝置鏈路（僅 Root Port / Downstream Port）
- 對 PCI-to-PCI Bridge 執行 Hot Reset（Secondary Bus Reset）
- 對支援的裝置執行 Function Level Reset (FLR)（依 Device Capabilities bit 28 判斷支援，Device Control 2 以 read-modify-write 觸發）
- sysfs 裝置操作（皆有確認與護欄）：`--rescan`（整條 bus 或指定 bridge 以下）、`--remove`（移除裝置；host bridge 一律拒絕、bridge 與 driver 綁定中裝置需 `--force`）、`--unbind-driver` / `--bind-driver DRIVER`
- 健壯性：Cap 鏈成環、非遞增鏈（cap_end 邊界）、截斷 config、裝置無回應（0xFFFF）皆有防護；config 讀取權限不足時降級為前 256 bytes 並明確警告 Extended Cap 可能缺失
- 寫入與 reset 操作預設要求確認（可用 `--yes` 跳過），失敗時以非零 exit code 結束
- （規劃中）自動尋找上游 bridge 執行 Secondary Bus Reset

## 前置需求

- 作業系統：Linux（透過 sysfs 存取 PCI 裝置）
- Python 3.10 以上（僅使用標準庫，無第三方相依）
- 權限需求：讀取 Header 前 64 bytes 通常不需 root；讀取 Capabilities 與 Extended Configuration Space（0x100 起）、寫入與 reset 操作需 root/sudo
- 硬體需求：PCI/PCIe 裝置；先以 `lspci` 查得目標裝置的 BDF（例如 `03:00.0`）
- 測試不需硬體：單元測試以假 config bytes 與 mock 執行

## 建置 / 安裝

無需建置。複製 `simplePCI.py` 到測試機即可執行：

```bash
chmod +x simplePCI.py
python3 simplePCI.py -h
```

## 使用方式

Dump Header 與 Capabilities（不指定其他操作時亦為預設行為）：

```bash
python3 simplePCI.py -s 03:00.0 -v
```

以 JSON 輸出同一份解碼結果（供腳本處理；`--json` 適用於唯讀模式，與 `-w`、`--link-disable`、`--hot-reset`、`--flr`、`--remove`、`--unbind-driver`、`--bind-driver`、`--rescan` 混用會報錯並以 exit code 2 結束）：

```bash
python3 simplePCI.py -s 03:00.0 --json
python3 simplePCI.py -s 03:00.0 --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['device'])"
```

JSON schema：頂層含 `device`、`header`、`capabilities`、`extended_capabilities`、`summary`、`config_size`、`warnings`（dump 模式在 sysfs 裝置目錄存在時另含 `system`；`--hexdump` 時另含 `hexdump` 字串）。`device` 為裝置摘要（`bdf`、`vendor_id`/`vendor_id_hex`/`vendor_name`、`device_id`/`device_id_hex`/`device_name`、`header_type`、`class_code`、`class_name`）；`header` 為 64-byte Header 的逐欄位解碼（Type 0 含 `bars` 陣列，每個 BAR 有 `index`/`value`/`value_hex`/`kind`/`prefetchable`/`address`/`address_hex`/`implemented`/`size_bytes`/`address_end`，64-bit Memory BAR 合併為單一條目、`value` 為合併後的 64-bit 位址並另附 `raw_low`/`raw_high` 原始 dword，大小已知時另附 `size`/`address_range`；另含 `command_decoded`/`status_decoded`/`bist_decoded` 與 `expansion_rom` 解碼；Type 1 另含 bus、bridge 欄位、`bridge_control_decoded` 與 `windows` 視窗範圍）；`capabilities` 與 `extended_capabilities` 為陣列，每個元素含 `offset`/`offset_hex`、`id`/`id_hex`、`name`、`next_offset`（Extended 另含 `version`）與 `fields`。`fields` 以暫存器為單位，每個暫存器為 `{"value": 整數, "value_hex": "0x...", <解碼子欄位>}`：布林子欄位為 `true`/`false`，列舉附 `_name` 字串（如 `current_link_speed_name: "8.0 GT/s (Gen3)"`），大小附 `_bytes` 整數，錯誤狀態附錯誤名稱清單（如 AER 的 `errors` 與 `summary` 判讀）。無逐欄位解碼器的 Cap，其 `fields` 含 `raw_dwords` 原始 dword 清單。`summary` 含 `link`（速度/寬度、降速旗標、近似頻寬、警告）、`aer`（錯誤判讀）、`device_status_errors`、`bars`、`warnings` 與 `healthy`。`system` 為 sysfs 脈絡（driver、IOMMU group、NUMA、link 屬性、resources）。

只看健康摘要、拓撲、快照與監控：

```bash
python3 simplePCI.py -s 03:00.0 --summary
python3 simplePCI.py --topology
python3 simplePCI.py --topology -s 00:01.0 --json
python3 simplePCI.py -s 03:00.0 --snapshot before.json
python3 simplePCI.py --diff before.json -s 03:00.0
python3 simplePCI.py --diff before.json after.json --json
python3 simplePCI.py -s 03:00.0 --watch --interval 0.5 --count 20
python3 simplePCI.py -s 03:00.0 --hexdump
```

snapshot 檔案 schema：`{"schema_version": 1, "tool": "simplePCI", "timestamp": ISO8601, "bdf": ..., "decode": <同 --json 的解碼結果>, "system": <sysfs 脈絡或 null>, "warnings": [...]}`。diff 輸出含 `has_changes`、`summary`（change_count 與 link/aer/bar/capability 分類清單）與 `changes`（每筆 `path`/`old`/`new`/`kind`）。watch 的 `--count 0`（預設）為持續輪詢直到 Ctrl-C；`--json` 時每筆事件為一行 JSON（`event` 為 `baseline` 或 `change`）。

寫入 Configuration Space（範例：將 Command Register 設為 `0x0007`；16-bit 暫存器建議用 `--width 2`，避免連同相鄰欄位一起寫入）：

```bash
sudo python3 simplePCI.py -s 03:00.0 -w 0x04 0x0007 --width 2
```

觸發特殊操作（Hot Reset 必須指定 bridge 的 BDF，不是 endpoint 的 BDF；先以 `lspci -t` 或本工具的 `--topology` 查拓樸找出上游 bridge）：

```bash
sudo python3 simplePCI.py -s 00:01.0 --link-disable
sudo python3 simplePCI.py -s 00:01.0 --hot-reset
sudo python3 simplePCI.py -s 03:00.0 --flr
```

sysfs 裝置操作（護欄見「安全與限制」）：

```bash
sudo python3 simplePCI.py --rescan                 # 整條 bus rescan
sudo python3 simplePCI.py -s 00:01.0 --rescan      # 只 rescan 該 bridge 以下
sudo python3 simplePCI.py -s 03:00.0 --unbind-driver
sudo python3 simplePCI.py -s 03:00.0 --bind-driver nvme
sudo python3 simplePCI.py -s 03:00.0 --remove      # driver 綁定中或 bridge 需再加 --force
```

參數說明：

| 參數 | 說明 |
|---|---|
| `-s B:D.F` | 選擇 PCI 裝置（可省略 domain，如 `03:00.0`，亦可寫全 `0000:03:00.0`；`--topology`、整條 bus `--rescan`、雙檔 `--diff` 時可省略） |
| `-v` | Dump Header + 標準與 Extended Capabilities List + 系統脈絡 + 健康摘要（未指定其他操作時為預設行為） |
| `-w OFFSET DATA` | 將 DATA 寫入 config offset OFFSET（整數，十進位或 `0x...`）；寫入前顯示將寫入的偏移、值與目前值 |
| `--width {1,2,4}` | `-w` 的寫入寬度（bytes，預設 4）；offset 須依寬度對齊 |
| `--link-disable` | Disable PCIe link（僅 Root Port / Downstream Port） |
| `--hot-reset` | Trigger Hot Reset / Secondary Bus Reset（僅 bridge BDF） |
| `--flr` | Trigger Function Level Reset |
| `--json` | 以 JSON 輸出（唯讀模式；與寫入/reset/remove 等操作混用報錯，exit code 2） |
| `--summary` | 只輸出健康摘要（Link、AER、BAR、警告） |
| `--hexdump` | 輸出 config space hex dump（與 `--json` 併用時加入 `hexdump` 欄位） |
| `--topology` | 輸出 PCI 拓撲樹（加 `-s` 只看該裝置子樹） |
| `--snapshot PATH` | 將裝置快照存為 JSON（`PATH` 為 `-` 時輸出到 stdout） |
| `--diff OLD [NEW]` | 比較快照：雙檔比較，或單檔加 `-s` 與目前狀態比較 |
| `--watch` | 輪詢 Link/AER 狀態，只輸出變化（首筆 baseline） |
| `--interval SECONDS` | watch 輪詢間隔秒數（預設 1.0） |
| `--count N` | watch 輪詢次數（預設 0 = 持續到 Ctrl-C） |
| `--rescan` | PCI rescan（無 `-s` 為整條 bus，有 `-s` 為該裝置以下） |
| `--remove` | 經 sysfs 移除裝置（護欄：host bridge 一律拒絕；bridge/driver 綁定中需 `--force`） |
| `--unbind-driver` | 解綁目前 driver |
| `--bind-driver DRIVER` | 綁定指定 driver |
| `--force` | 覆寫 `--remove` 護欄（確認提示仍需 `--yes` 跳過） |
| `--sysfs-root PATH` | sysfs PCI devices 根路徑（預設 `/sys/bus/pci/devices`，測試/特殊環境用） |
| `--pci-ids PATH` | pci.ids 檔案路徑（Vendor/Device 名稱查表；亦可用環境變數 `SIMPLEPCI_PCI_IDS`） |
| `--yes` | 跳過寫入/reset 的確認提示（腳本自動化用，慎用） |
| `-h`, `--help` | 顯示說明 |

Exit code：成功為 0；參數錯誤、裝置不存在、權限不足或操作失敗為非零。

### 輸出範例

以下為合成 config space（單元測試的 `make_rich_cfg()` 假資料：Root Port、Gen4/x16、AER 有錯誤紀錄、2 個 Resizable BAR 等）實際跑出的輸出節錄，省略處以「... (中略) ...」標記；完整 dump 在 Capabilities 之後另有 `<System>`（sysfs 脈絡）與 `<Summary>`（健康摘要）區段。真實裝置的數值依硬體而異：

```text
$ python3 simplePCI.py -s 03:00.0 -v
<PCI header>
Offset  Bits    Name                          Attr     Value
---------------------------------------------------------------
0x00  15:0    Vendor ID                      RO      0x8086
0x02  15:0    Device ID                      RO      0x1234
0x04  15:0    Command                        RW      0x0007
0x06  15:0    Status                         RO/RC   0x0010
0x08  7:0     Revision ID                    RO      0x01
0x09  7:0     Prog IF                        RO      0x02
0x0A  7:0     Subclass                       RO      0x08
0x0B  7:0     Class Code                     RO      0x01
Class: 0x010802 (Mass Storage / NVM / NVMe)
Vendor: Intel (0x8086)
0x0C  7:0     Cache Line Size                RW      0x00
... (中略) ...
<Capabilities List>
Offset  ID   Next  Name
-----------------------------------------
0x50   0x10  0x90  PCI Express
    PCIe capabilities: 0x0B42
      Capability version: 2
      Device port type: 4 (Root Port)
      Slot implemented: yes
      Interrupt message number: 5
    ... (中略) ...
    Link capabilities: 0x0705AD04
      Max link speed: 4 (16.0 GT/s (Gen4))
      Maximum link width: 16
      ASPM support: 3 (L0s and L1)
      L0s exit latency: 2 (128-256 ns)
      L1 exit latency: 3 (4-8 µs)
      Clock power management: yes
      Surprise down error reporting capable: no
      Data link layer link active reporting capable: no
      Link bandwidth notification capability: no
      ASPM optionality compliance: no
      Port number: 7
    Link status: 0x3083
      Current link speed: 3 (8.0 GT/s (Gen3))
      Negotiated link width: 8
      Link training: no
      Slot clock configuration: yes
      Data link layer link active: yes
      Link bandwidth management status: no
      Link autonomous bandwidth status: no
    Slot capabilities: 0x00188CC3
    ... (中略) ...
<Extended Capabilities List>
Offset  ID      Next   Ver  Name
-----------------------------------------
0x100   0x0001  0x160  v2   Advanced Error Reporting (AER)
    Uncorrectable error status: 0x00004010
      Errors: Data Link Protocol Error, Completion Timeout
    Uncorrectable error mask: 0x00001000
      Masked errors: Poisoned TLP Received
    Uncorrectable error severity: 0x00004000
      Fatal errors: Completion Timeout
    Correctable error status: 0x00002040
      Errors: Bad TLP, Advisory Non-Fatal Error
    ... (中略) ...
    Error source identification: 0x05000300
      Correctable error source ID: 768 (0x0300)
      Fatal nonfatal error source ID: 1280 (0x0500)
0x160   0x000D  0x180  v1   Access Control Services (ACS)
    ... (中略) ...
0x180   0x0010  0x1C0  v1   Single Root I/O Virtualization (SR-IOV)
    SR-IOV capabilities: 0x00600002
      VF migration capable: no
      ARI capable hierarchy: yes
      VF migration interrupt message number: 3
    ... (中略) ...
    Total VFs: 64
    Num VFs: 4
    Function dependency link: 0
    First VF offset: 256
    VF stride: 2
    VF device ID: 4661 (0x1235)
    Supported page sizes: 0x00000201
      Page sizes: 4 KiB, 2 MiB
0x1C0   0x0015  0x200  v1   Resizable BAR
    Number of resizable BARs: 2
    BARs:
      [0]
        BAR index: 0
        Capability: 0x00103008
        Supported sizes mask: 259 (0x00103)
        Supported sizes: 1 MiB, 2 MiB, 256 MiB
        Control: 0x00000800
        Control BAR index: 0
        Current size encoding: 8
        Current size: 256 MiB (268435456 bytes)
      [1]
    ... (中略) ...
```

同一份合成資料的 `--json` 輸出節錄（`header` 與各 Cap 的 `fields` 僅保留部分欄位示意結構）：

```json
$ python3 simplePCI.py -s 03:00.0 --json
{
  "device": {
    "bdf": "0000:03:00.0",
    "vendor_id": 32902,
    "vendor_id_hex": "0x8086",
    "device_id": 4660,
    "device_id_hex": "0x1234",
    "header_type": 0,
    "class_code": "0x010802",
    "class_name": "Mass Storage / NVM / NVMe"
  },
  "header": {
    "vendor_id": 32902,
    "device_id": 4660,
    "command": 7,
    "status": 16,
    "class_code_combined": "0x010802",
    "class_name": "Mass Storage / NVM / NVMe",
    "header_type": 0
  },
  "capabilities": [
    {
      "offset": 80,
      "offset_hex": "0x50",
      "id": 16,
      "id_hex": "0x10",
      "name": "PCI Express",
      "next_offset": 144,
      "fields": {
        "link_status": {
          "value": 12419,
          "value_hex": "0x3083",
          "current_link_speed": 3,
          "current_link_speed_name": "8.0 GT/s (Gen3)",
          "negotiated_link_width": 8,
          "link_training": false,
          "slot_clock_configuration": true,
          "data_link_layer_link_active": true,
          "link_bandwidth_management_status": false,
          "link_autonomous_bandwidth_status": false
        }
      }
    }
  ],
  "extended_capabilities": [
    {
      "offset": 448,
      "offset_hex": "0x1C0",
      "id": 21,
      "id_hex": "0x0015",
      "version": 1,
      "name": "Resizable BAR",
      "next_offset": 512,
      "fields": {
        "number_of_resizable_bars": 2,
        "bars": [
          {
            "bar_index": 0,
            "capability": {
              "value": 1060872,
              "value_hex": "0x00103008"
            },
            "supported_sizes_mask": 259,
            "supported_sizes_mask_hex": "0x00103",
            "supported_sizes": [
              "1 MiB",
              "2 MiB",
              "256 MiB"
            ],
            "supported_sizes_bytes": [
              1048576,
              2097152,
              268435456
            ],
            "control": {
              "value": 2048,
              "value_hex": "0x00000800"
            },
            "control_bar_index": 0,
            "current_size_encoding": 8,
            "current_size": "256 MiB",
            "current_size_bytes": 268435456
          },
          {
            "bar_index": 2,
            "capability": {
              "value": 20482,
              "value_hex": "0x00005002"
            },
            "supported_sizes_mask": 5,
            "supported_sizes_mask_hex": "0x00005",
            "supported_sizes": [
              "1 MiB",
              "4 MiB"
            ],
            "supported_sizes_bytes": [
              1048576,
              4194304
            ],
            "control": {
              "value": 514,
              "value_hex": "0x00000202"
            },
            "control_bar_index": 2,
            "current_size_encoding": 2,
            "current_size": "4 MiB",
            "current_size_bytes": 4194304
          }
        ]
      }
    }
  ]
}
```

寫入範例（範例，格式示意）：

```text
$ sudo python3 simplePCI.py -s 03:00.0 -w 0x04 0x0007 --width 2
About to write 0x0007 (16-bit) to 0000:03:00.0 config offset 0x04 (current value 0x0000)
Writing PCI config space can make the device or system unstable. Back up the current value first.
Proceed? [y/N] y
Wrote 0x0007 to 0000:03:00.0 @ 0x04
Read  0x0007 from 0000:03:00.0 @ 0x04
```

FLR 範例（範例，格式示意；offset 依 PCIe Capability 位置而異）：

```text
$ sudo python3 simplePCI.py -s 03:00.0 --flr
Trigger Function Level Reset on 0000:03:00.0? Ensure the driver is unbound or prepared for reset.
Proceed? [y/N] y
Wrote 0x8000 to 0000:03:00.0 @ 0x78
Read  0x8000 from 0000:03:00.0 @ 0x78
0000:03:00.0: Function Level Reset triggered successfully
```

## 專案結構

| 檔案 | 說明 |
|---|---|
| `simplePCI.py` | 主程式：sysfs 讀寫、Header/Capabilities 解析與逐項解碼、文字/`--json` 輸出、Link Disable / Hot Reset / FLR |
| `test_simplePCI.py` | 單元測試（假 config bytes + mock，不需硬體） |
| `Makefile` | `make test` / `make lint` 捷徑 |
| `README.md` | 本文件 |
| `LICENSE` | MIT 授權全文 |
| `.gitignore` | 排除 Python 快取與建置產物 |

## 運作原理

- 透過 Linux sysfs 的 `/sys/bus/pci/devices/<BDF>/config` 檔案以 seek/read/write 存取 Configuration Space，不需 `/dev/mem` 或第三方工具
- 標準 Header 為前 64 bytes；標準 Capabilities List 由 offset 0x34 的 Capabilities Pointer 串連走訪（低 2 bit 為保留位元，程式以遮罩與邊界檢查防護，並以 visited set 防清單成環）
- PCIe Extended Capabilities 位於 offset 0x100 起，每個 header 為一個 dword（bits 15:0 為 ID、19:16 為版本、31:20 為下一個 offset），程式讀取 4096 bytes 後逐一走訪
- 解碼與呈現分離：`decode_config()` 先把 config bytes 解碼成結構化 dict（header、capabilities、extended_capabilities），文字輸出與 `--json` 都由同一份 dict 渲染，兩種格式的欄位值永遠一致；每個解碼器只讀自己 Cap 範圍內的 bytes（以下一個 Cap 的 offset 為界），config 被截斷時只輸出讀得到的欄位、不會越界或崩潰
- PCIe Capability 內的暫存器 offset 依 PCIe Base Specification：Device Capabilities 在 cap+0x04（bit 28 為 FLR Capability）、Link Control/Status 在 cap+0x10/0x12、Device Control 2 在 cap+0x28（bit 15 為 Initiate FLR）；Slot 暫存器僅在 Slot Implemented（PCIe Capabilities Register bit 8）時解碼，Root 暫存器僅在 Root Port 時解碼，Version 2 暫存器（Device Capabilities 2 起）僅在 Capability Version ≥ 2 時解碼
- Extended Capability 解碼依各 Cap 的規格佈局：AER 的 Uncorrectable/Correctable Error Status 在 cap+0x04/+0x10、Error Source Identification 在 cap+0x34；SR-IOV 的 TotalVFs 在 cap+0x0E、Supported Page Sizes 在 cap+0x1C（bit n = 2^(n+12) bytes）；Resizable BAR 每個 BAR 一組 Capability/Control dword（支援大小遮罩 bit 12+n 與 Control 的 BAR Size 值 n 皆為 2^(20+n) bytes）；Secondary PCIe 的逐 lane Equalization Control 以 Link Status 的 Negotiated Link Width 為 lane 數；DPC 的 Trigger Reason 依 Status bits 1:0 與 7:6 解碼；L1 PM Substates 的 T_POWER_ON 以 Value × 2^Scale 換算為 µs
- 標準 Cap 解碼同樣依規格佈局並以 cap_end 為界：MSI 的 Message Data 偏移依 64-bit Capable 位元決定、Mask/Pending 僅在 Per-Vector Masking 時出現，Extended Message Data Capable 時資料為 32-bit；MSI-X 的 Table Size 為欄位值 +1；PM 的 PME Support 以 D0/D1/D2/D3hot/D3cold 狀態清單呈現
- 健康摘要由解碼結果推導：Link 降速判斷為 Current < Max（速度與寬度分開判讀），近似頻寬 = GT/s × lane 數 × 編碼效率（Gen1/2 為 8b/10b、Gen3–5 為 128b/130b、Gen6 以 0.96 近似）÷ 8；AER 判讀以 Status & ~Mask 為 active 錯誤、再以 Severity 分 fatal/non-fatal；link 暫存器全零（無實際 link 的 host bridge 等）不產生摘要，避免假警告
- BAR 大小來源（皆不寫入硬體）：Resizable BAR 的目前大小，或 sysfs `resource` 檔案的 kernel 記帳（start/end/flags）；兩者皆無時 `size_bytes` 為 null。本工具不做 all-ones sizing probe
- 拓撲父子關係：優先由 sysfs 裝置路徑的 resolved path 推導（`/sys/devices/pci0000:00/0000:00:01.0/0000:03:00.0`），無法推導時以 bridge 的 secondary/subordinate bus 範圍推斷（取包含該 bus 的最小範圍 bridge）；此設計使拓撲邏輯可用合成 sysfs 樹測試
- snapshot 為解碼結果 + sysfs 脈絡的 JSON 封裝（`schema_version: 1`）；diff 將 Cap 清單以 (id, offset) 對齊後逐欄位比較，Header/summary/system 遞迴比較，產出 `path: old -> new` 變化清單與 link/AER/BAR 分類摘要
- watch 每輪重新讀取 config 並抽取 Link Status、AER Status、Device Status 三組狀態，與上一輪比較後只輸出變化；讀取/睡眠/輸出皆可注入以便測試
- 所有寫入皆先驗證 offset 對齊與值範圍；修改單一位元時一律 read-modify-write，只動目標 bit、保留其餘位元原值，寫後 read-back 比對並對唯讀位元忽略寫入的情況提出警告

## 安全與限制

- **硬體寫入安全警告：寫入 PCI 設定空間可能導致裝置異常、系統不穩定甚至當機，使用者自負風險。寫入前請先備份原值（程式會顯示目前值），並確認目標 BDF、offset 與值正確；建議先在可重開機的測試環境驗證。**
- 寫入與 reset 操作需 root/sudo，且預設要求互動確認；`--yes` 會跳過確認，僅建議在已驗證的腳本中使用
- 裝置仍被 kernel driver 綁定時執行 FLR / Hot Reset / Link Disable，可能造成 driver 錯誤、I/O 失敗或裝置消失；建議先 unbind driver（或確認 driver 能承受 reset）再操作，操作後以 `lspci` 確認裝置狀態，必要時重新掃描（rescan）或重開機
- Link Disable 僅支援 Root Port / Downstream Port；執行後下游裝置將無法存取，直到重新啟用 link 或重開機
- Hot Reset 僅能對 PCI-to-PCI Bridge 執行（Header Type 1），必須指定 bridge 的 BDF；本工具不自動尋找上游 bridge（規劃中）
- FLR 僅支援 Device Capabilities bit 28 為 1 的裝置；不支援的裝置會直接報錯、不寫入
- Extended Configuration Space（0x100 起）需裝置與平台支援且通常需 root 才能讀取；讀不到時 Extended Capabilities 清單顯示為 none，不影響標準清單解析
- Header 解碼支援 Type 0 與 Type 1；其他 Header Type 僅顯示 raw dwords。Vendor/Device 名稱解碼需 pci.ids，目前僅解碼 Class Code 基本分類（規劃中）
- `--json` 為唯讀輸出，不寫入任何暫存器；與寫入/reset/remove/bind/rescan 參數混用時直接報錯（exit code 2），避免腳本誤以為 JSON 模式下操作有執行
- `--remove` 護欄：host bridge（class 0x060000）一律拒絕；bridge（Header Type 1）與 driver 綁定中的裝置未加 `--force` 時拒絕（建議先 `--unbind-driver`）；移除後裝置消失直到 rescan 或重開機，進行中的 I/O 會失敗。`--bind-driver` 驗證 driver 名稱格式，避免路徑注入。`--rescan` 會重新列舉新出現的裝置
- 逐項解碼的欄位定義依 PCIe Base Specification 的暫存器佈局實作並以合成 config space 測試驗證；尚未在真實硬體上逐欄位對照 `lspci -vvv` 驗證，特殊裝置的保留位元或廠商擴充欄位可能與解碼名稱不完全對應，判讀時請同時看原始 `value_hex`。部分較冷門的 Extended Cap（MR-IOV、PMUX、SFI、FRS、RTR、Alternate Protocol、IDE stream 暫存器等）僅解碼 Capability/Control/Status 主要欄位或以 raw dwords 呈現
- Vendor/Device 名稱：內建表僅涵蓋常見廠商，未涵蓋者顯示 Unknown；完整名稱請提供 pci.ids（`--pci-ids` 或系統預設路徑）。Device 名稱僅在 pci.ids 命中時顯示，否則為 null
- BAR 大小僅來自 Resizable BAR 或 sysfs `resource`；非 resizable 且 sysfs 不可讀時大小為 null（本工具不做 sizing probe）。近似頻寬為估算值，未計 TLP overhead 與 flow control 影響
- Power Budgeting 的 Data 暫存器內容取決於目前 Data Select 值，本工具不改變 Data Select（唯讀判讀）；VPD Data 同理需軟體先寫入位址並輪詢 flag，本工具僅呈現暫存器現值
- snapshot diff 以 (id, offset) 對齊 Cap：同一 Cap 若在兩次快照間 offset 改變，會呈現為移除+新增而非欄位變化
- 唯讀（RO）與保留位元會忽略寫入，read-back 與寫入值不同不必然代表失敗，程式會印出警告供判斷

## 測試

```bash
make test
# 或
python3 -m unittest -v test_simplePCI
```

測試以假 config bytes、合成 sysfs 樹與 mock 的 sysfs 讀寫執行，不需硬體與 root，共 138 個測試，覆蓋：BDF 驗證、標準與 Extended Capabilities 走訪（含遮罩、成環、截斷、0xFFFF 無回應防護）、寫入對齊與範圍驗證、FLR 支援判斷讀取 Device Capabilities bit 28 與 Device Control 2 的 read-modify-write、Hot Reset de-assert 前重讀、Link Disable 的 Port Type 檢查、`-w` 寫入路徑、Type 0/Type 1 Header 輸出；逐項解碼：合成 config space（`make_rich_cfg()`、`make_std_caps_cfg()`、`make_ext_caps_cfg()`）斷言 PCIe Capability 與全部標準 Cap（PM、MSI/MSI-X、VPD、AF、EA、FPB 等）及 Extended Cap（AER、ACS、SR-IOV、Resizable BAR、Secondary PCIe、DPC、L1SS、VC、DSN、ATS、PRI、PASID、Multicast、TPH、LTR、PTM、Lane Margining、DOE、IDE、DVSEC 等）的關鍵欄位值；AER 摘要判讀與 Link 降速警告、BAR 範圍與 bridge 視窗、pci.ids 解析；sysfs 脈絡與 resource 解析、拓撲樹建構與子樹渲染、snapshot 存取與 diff 分類、watch 只輸出變化（含 JSON lines）、remove/unbind/bind/rescan 護欄（host bridge 拒絕、bridge/driver 需 force）皆以合成 sysfs 樹驗證寫入目標檔案；`--json` 輸出可被 `json.loads` 解析、與寫入操作混用被拒絕（exit code 2）；隨機 config bytes fuzz（20 個種子）不崩潰且 JSON 可序列化；截斷 config 與短讀警告。另含 QEMU 實測迴歸測試：DevCap2/DevCtl2 欄位位置（以實測原始值 `0x00300000` 斷言 ExtFmt/EETLP/MaxEETLP 解碼與文字輸出不誤報 10-bit Tag Requester）與 64-bit BAR 配對合併（Type 0/Type 1、prefetchable、高 dword 為 0、奇數索引與最後一個 slot 的截斷情況）。硬體相關的實際 reset/remove 行為仍需在真實裝置上驗證。

## 授權

MIT License，見 `LICENSE`。
