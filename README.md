# simplePCI

simplePCI 是輕量級 PCI/PCIe Configuration Space 解析與操作工具，以 Python 透過 Linux sysfs 讀取裝置設定空間，適合 PCIe/NVMe 測試與除錯。零相依、單一檔案即可執行。

本專案定位為實用除錯工具：讀取與解析為唯讀操作；寫入與 reset 操作會實際改變硬體狀態，使用前請先閱讀「安全與限制」。

## 功能特色

- 讀取並解析 PCI/PCIe Header（Vendor/Device、Command/Status、BAR、Subsystem、Interrupt 等欄位），依 Header Type 分流 Type 0（endpoint）與 Type 1（bridge）欄位，BAR 附 Memory/IO、32/64-bit、prefetchable 簡易解碼，Class Code 附基本分類名稱
- 走訪並列出標準 Capabilities List，顯示各 Cap 的 offset、ID 與名稱
- 走訪 PCIe Extended Capabilities（offset 0x100 起），顯示 AER、SR-IOV、Resizable BAR、DSN 等 Extended Cap 的 offset、ID、版本與名稱
- 透過 sysfs 直接讀寫 Configuration Space 暫存器（`-w`，支援 1/2/4-byte 寬度，寫入前顯示目標與目前值，寫後 read-back 比對）
- 觸發 PCIe Link Disable，關閉裝置鏈路（僅 Root Port / Downstream Port）
- 對 PCI-to-PCI Bridge 執行 Hot Reset（Secondary Bus Reset）
- 對支援的裝置執行 Function Level Reset (FLR)（依 Device Capabilities bit 28 判斷支援，Device Control 2 以 read-modify-write 觸發）
- 寫入與 reset 操作預設要求確認（可用 `--yes` 跳過），失敗時以非零 exit code 結束
- （規劃中）逐 Cap 詳細解碼（PCIe Link Status 的 Gen/寬度、MSI/MSI-X、PM power state）
- （規劃中）以 pci.ids 顯示 Vendor/Device 名稱、`--json` 與 `--hexdump` 輸出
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
| `--yes` | 跳過寫入/reset 的確認提示（腳本自動化用，慎用） |
| `-h`, `--help` | 顯示說明 |

Exit code：成功為 0；參數錯誤、裝置不存在、權限不足或操作失敗為非零。

### 輸出範例

以下為範例（格式示意，數值依實際裝置而異）：

```text
$ python3 simplePCI.py -s 03:00.0 -v

<PCI header>
Offset  Bits    Name                          Attr     Value
---------------------------------------------------------------
0x00  15:0    Vendor ID                     RO      0x8086
0x02  15:0    Device ID                     RO      0x1234
0x04  15:0    Command                       RW      0x0007
0x06  15:0    Status                        RO/RC   0x0010
0x08  7:0     Revision ID                   RO      0x01
0x09  7:0     Prog IF                       RO      0x02
0x0A  7:0     Subclass                      RO      0x08
0x0B  7:0     Class Code                    RO      0x01
Class: 0x010802 (Mass Storage / NVM / NVMe)
0x10  31:0    BAR0 (Mem64 Prefetch)          RW      0xFE000000
0x34  7:0     Capabilities Ptr              RO      0x50

<Capabilities List>
Offset  ID   Next  Name
-----------------------------------------
0x50   0x10  0x70  PCI Express
0x70   0x05  0x00  MSI (Message Signaled Interrupts)

<Extended Capabilities List>
Offset  ID      Next   Ver  Name
-----------------------------------------
0x100   0x0001  0x140  v1   Advanced Error Reporting (AER)
0x140   0x0015  0x000  v1   Resizable BAR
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
| `simplePCI.py` | 主程式：sysfs 讀寫、Header/Capabilities 解析、Link Disable / Hot Reset / FLR |
| `test_simplePCI.py` | 單元測試（假 config bytes + mock，不需硬體） |
| `Makefile` | `make test` / `make lint` 捷徑 |
| `README.md` | 本文件 |
| `LICENSE` | MIT 授權全文 |
| `.gitignore` | 排除 Python 快取與建置產物 |

## 運作原理

- 透過 Linux sysfs 的 `/sys/bus/pci/devices/<BDF>/config` 檔案以 seek/read/write 存取 Configuration Space，不需 `/dev/mem` 或第三方工具
- 標準 Header 為前 64 bytes；標準 Capabilities List 由 offset 0x34 的 Capabilities Pointer 串連走訪（低 2 bit 為保留位元，程式以遮罩與邊界檢查防護，並以 visited set 防清單成環）
- PCIe Extended Capabilities 位於 offset 0x100 起，每個 header 為一個 dword（bits 15:0 為 ID、19:16 為版本、31:20 為下一個 offset），程式讀取 4096 bytes 後逐一走訪
- PCIe Capability 內的暫存器 offset 依 PCIe Base Specification：Device Capabilities 在 cap+0x04（bit 28 為 FLR Capability）、Link Control/Status 在 cap+0x10/0x12、Device Control 2 在 cap+0x28（bit 15 為 Initiate FLR）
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
- 唯讀（RO）與保留位元會忽略寫入，read-back 與寫入值不同不必然代表失敗，程式會印出警告供判斷

## 測試

```bash
make test
# 或
python3 -m unittest -v test_simplePCI
```

測試以假 config bytes 與 mock 的 sysfs 讀寫執行，不需硬體與 root，覆蓋：BDF 驗證、標準與 Extended Capabilities 走訪（含遮罩、成環、截斷防護）、寫入對齊與範圍驗證、FLR 支援判斷讀取 Device Capabilities bit 28 與 Device Control 2 的 read-modify-write、Hot Reset de-assert 前重讀、Link Disable 的 Port Type 檢查、`-w` 寫入路徑、Type 0/Type 1 Header 輸出。硬體相關的實際 reset 行為仍需在真實裝置上驗證。

## 授權

MIT License，見 `LICENSE`。
