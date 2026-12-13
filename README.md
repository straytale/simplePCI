# simplePCI

simplePCI 是輕量級 PCI/PCIe Configuration Space 解析與操作工具，以 Python 透過 Linux sysfs 讀取裝置設定空間，適合 PCIe/NVMe 測試與除錯。零相依、單一檔案即可執行。

本專案定位為實用除錯工具：讀取與解析為唯讀操作；寫入與 reset 操作會實際改變硬體狀態，使用前請先閱讀「安全與限制」。

## 功能特色

- 讀取並解析 PCI/PCIe Header（Vendor/Device、Command/Status、BAR、Subsystem、Interrupt 等欄位），依 Header Type 分流 Type 0（endpoint）與 Type 1（bridge）欄位，BAR 附 Memory/IO、32/64-bit、prefetchable 簡易解碼（64-bit Memory BAR 會與下一個 BAR 合併為單一條目，顯示合併後的 64-bit 位址），Class Code 附基本分類名稱
- 走訪並列出標準 Capabilities List，顯示各 Cap 的 offset、ID 與名稱；PCI Express Capability 逐項解碼：Device Capabilities/Control/Status、Link Capabilities（Max Link Speed/Width、ASPM Support）、Link Control/Status（Current Link Speed/Width、Link Training）、Slot Capabilities/Control/Status（有 slot 時）、Root 暫存器（Root Port）與 Version 2 的 Device/Link Capabilities 2 等欄位
- 走訪 PCIe Extended Capabilities（offset 0x100 起），顯示各 Extended Cap 的 offset、ID、版本與名稱，並逐項解碼關鍵欄位：AER（Uncorrectable/Correctable Error Status 與錯誤名稱、Mask/Severity、Error Source Identification）、ACS（Capability/Control 位元、Egress Control Vector）、SR-IOV（TotalVFs、NumVFs、First VF Offset、VF Stride、VF Device ID、Supported/System Page Sizes、VF BAR）、Resizable BAR（每個 BAR 的索引、支援大小與目前大小）、Secondary PCIe（Link Control 3、Lane Error Status、逐 lane Equalization Control）、DPC（Capability/Control/Status、Trigger Reason、Error Source ID）、L1 PM Substates（Capabilities/Control 1/2、T_POWER_ON 換算）
- `--json` 結構化輸出：同一份解碼結果輸出為 JSON（device、header、capabilities、extended_capabilities 四個區段），供腳本處理；與人類可讀輸出共用解碼邏輯，不會出現兩邊數值不一致
- 透過 sysfs 直接讀寫 Configuration Space 暫存器（`-w`，支援 1/2/4-byte 寬度，寫入前顯示目標與目前值，寫後 read-back 比對）
- 觸發 PCIe Link Disable，關閉裝置鏈路（僅 Root Port / Downstream Port）
- 對 PCI-to-PCI Bridge 執行 Hot Reset（Secondary Bus Reset）
- 對支援的裝置執行 Function Level Reset (FLR)（依 Device Capabilities bit 28 判斷支援，Device Control 2 以 read-modify-write 觸發）
- 寫入與 reset 操作預設要求確認（可用 `--yes` 跳過），失敗時以非零 exit code 結束
- （規劃中）MSI/MSI-X、Power Management 等其他標準 Cap 的逐項解碼（目前僅列出 ID 與名稱）
- （規劃中）以 pci.ids 顯示 Vendor/Device 名稱、`--hexdump` 輸出
- （規劃中）自動尋找上游 bridge 執行 Secondary Bus Reset、reset 前後 snapshot diff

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

以 JSON 輸出同一份解碼結果（供腳本處理；`--json` 僅適用於 dump 模式，與 `-w`、`--link-disable`、`--hot-reset`、`--flr` 混用會報錯並以 exit code 2 結束）：

```bash
python3 simplePCI.py -s 03:00.0 --json
python3 simplePCI.py -s 03:00.0 --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['device'])"
```

JSON schema：頂層四個鍵。`device` 為裝置摘要（`bdf`、`vendor_id`/`vendor_id_hex`、`device_id`/`device_id_hex`、`header_type`、`class_code`、`class_name`）；`header` 為 64-byte Header 的逐欄位解碼（Type 0 含 `bars` 陣列，每個 BAR 有 `index`/`value`/`value_hex`/`kind`/`prefetchable`/`address`/`address_hex`，64-bit Memory BAR 合併為單一條目、`value` 為合併後的 64-bit 位址並另附 `raw_low`/`raw_high` 原始 dword；Type 1 含 bus 與 bridge 欄位）；`capabilities` 與 `extended_capabilities` 為陣列，每個元素含 `offset`/`offset_hex`、`id`/`id_hex`、`name`、`next_offset`（Extended 另含 `version`）與 `fields`。`fields` 以暫存器為單位，每個暫存器為 `{"value": 整數, "value_hex": "0x...", <解碼子欄位>}`：布林子欄位為 `true`/`false`，列舉附 `_name` 字串（如 `current_link_speed_name: "8.0 GT/s (Gen3)"`），大小附 `_bytes` 整數，錯誤狀態附錯誤名稱清單（如 AER 的 `errors`）。尚未逐項解碼的 Cap，其 `fields` 為空物件 `{}`。

寫入 Configuration Space（範例：將 Command Register 設為 `0x0007`；16-bit 暫存器建議用 `--width 2`，避免連同相鄰欄位一起寫入）：

```bash
sudo python3 simplePCI.py -s 03:00.0 -w 0x04 0x0007 --width 2
```

觸發特殊操作（Hot Reset 必須指定 bridge 的 BDF，不是 endpoint 的 BDF；先以 `lspci -t` 查拓樸找出上游 bridge）：

```bash
sudo python3 simplePCI.py -s 00:01.0 --link-disable
sudo python3 simplePCI.py -s 00:01.0 --hot-reset
sudo python3 simplePCI.py -s 03:00.0 --flr
```

參數說明：

| 參數 | 說明 |
|---|---|
| `-s B:D.F` | 選擇 PCI 裝置（必填；可省略 domain，如 `03:00.0`，亦可寫全 `0000:03:00.0`） |
| `-v` | Dump Header + 標準與 Extended Capabilities List（未指定其他操作時為預設行為） |
| `-w OFFSET DATA` | 將 DATA 寫入 config offset OFFSET（整數，十進位或 `0x...`）；寫入前顯示將寫入的偏移、值與目前值 |
| `--width {1,2,4}` | `-w` 的寫入寬度（bytes，預設 4）；offset 須依寬度對齊 |
| `--link-disable` | Disable PCIe link（僅 Root Port / Downstream Port） |
| `--hot-reset` | Trigger Hot Reset / Secondary Bus Reset（僅 bridge BDF） |
| `--flr` | Trigger Function Level Reset |
| `--json` | 以 JSON 輸出解碼結果（僅 dump 模式；與 `-w`/`--link-disable`/`--hot-reset`/`--flr` 混用報錯） |
| `--yes` | 跳過寫入/reset 的確認提示（腳本自動化用，慎用） |
| `-h`, `--help` | 顯示說明 |

Exit code：成功為 0；參數錯誤、裝置不存在、權限不足或操作失敗為非零。

### 輸出範例

以下為合成 config space（單元測試的 `make_rich_cfg()` 假資料：Root Port、Gen4/x16、AER 有錯誤紀錄、2 個 Resizable BAR 等）實際跑出的輸出節錄，省略處以「... (中略) ...」標記；真實裝置的數值依硬體而異：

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
- `--json` 為唯讀 dump 輸出，不寫入任何暫存器；與寫入/reset 參數混用時直接報錯（exit code 2），避免腳本誤以為 JSON 模式下操作有執行
- 逐項解碼的欄位定義依 PCIe Base Specification 的暫存器佈局實作並以合成 config space 測試驗證；尚未在真實硬體上逐欄位對照 `lspci -vvv` 驗證，特殊裝置的保留位元或廠商擴充欄位可能與解碼名稱不完全對應，判讀時請同時看原始 `value_hex`
- 標準 Cap 目前僅 PCI Express Capability 有逐項解碼；MSI/MSI-X、Power Management 等 Cap 僅列出 ID 與名稱（`fields` 為空），規劃中補齊
- 唯讀（RO）與保留位元會忽略寫入，read-back 與寫入值不同不必然代表失敗，程式會印出警告供判斷

## 測試

```bash
make test
# 或
python3 -m unittest -v test_simplePCI
```

測試以假 config bytes 與 mock 的 sysfs 讀寫執行，不需硬體與 root，共 67 個測試，覆蓋：BDF 驗證、標準與 Extended Capabilities 走訪（含遮罩、成環、截斷防護）、寫入對齊與範圍驗證、FLR 支援判斷讀取 Device Capabilities bit 28 與 Device Control 2 的 read-modify-write、Hot Reset de-assert 前重讀、Link Disable 的 Port Type 檢查、`-w` 寫入路徑、Type 0/Type 1 Header 輸出；以及逐項解碼：合成 config space（`make_rich_cfg()`）斷言 PCIe Capability 的 Link Speed/Width、ASPM、Slot/Root/Version 2 暫存器與 AER、ACS、SR-IOV、Resizable BAR、Secondary PCIe、DPC、L1 PM Substates 的關鍵欄位值，`--json` 輸出可被 `json.loads` 解析且欄位正確、與寫入/reset 混用被拒絕（exit code 2）、截斷的 Extended Cap 不崩潰。另含 QEMU 實測迴歸測試：DevCap2/DevCtl2 欄位位置（以實測原始值 `0x00300000` 斷言 ExtFmt/EETLP/MaxEETLP 解碼與文字輸出不誤報 10-bit Tag Requester）與 64-bit BAR 配對合併（Type 0/Type 1、prefetchable、高 dword 為 0、奇數索引與最後一個 slot 的截斷情況）。硬體相關的實際 reset 行為仍需在真實裝置上驗證。

## 授權

MIT License，見 `LICENSE`。
