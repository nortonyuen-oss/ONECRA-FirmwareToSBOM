# fw2sbom

Evidence-based **CycloneDX 1.6 / SPDX 2.3** SBOM generator for embedded firmware images
(`.bin`):Linux 裝置(router / gateway / NVR:uImage + 壓縮 kernel + SquashFS
rootfs)、**Espressif ESP32 系列**(application image 與整顆 flash dump)、
**UEFI / PC BIOS**(Intel flash descriptor + firmware volume + 模組清單)、
ARM Cortex-M 映像、MCS-51(8051)映像(顯示控制器 / monitor scaler
韌體),以及廠商 **packetized / ISP-dump** 格式(自動去框)。
Designed to run out-of-the-box on Kali Linux (Python 3.9+, stdlib only — no pip
dependencies).

## 分析流程 (Pipeline)

0. **封包容器偵測與去框 (de-framing)** — 見下方〈封包化映像〉
0.5 **容器走訪與解壓** — uImage 檔頭、壓縮區段、SquashFS 檔案系統;每個區段
   各自分析,rootfs 內的套件資料庫直接讀出(見下方〈Linux 裝置韌體〉)
1. **Binary fingerprint 與指令集判定**
   - `file(1)` / libmagic 判讀(若系統有 `file` 指令,Kali 預設有),記為
     `fw2sbom:file_magic`
   - **格式描述** `fw2sbom:detected_format`:由 fw2sbom 實際解析到的結構寫成,例如
     「U-Boot FIT image + SquashFS 4.0 (xz) + OpenWrt image metadata」。Windows 上
     沒有 `file(1)`,portable 版的 `file_magic` 一向是空的;這一項兩個平台都有,
     而且獨立成欄,不冒充 `file(1)` 的結果
   - SHA-256 / SHA-1 / MD5 hash
   - **ARM Cortex-M**:initial SP 是否指向典型 SRAM(0x2000xxxx 等)、reset
     vector 是否設 Thumb bit、slots 2–15 是否為合理 exception vectors
   - **MCS-51 (8051)**:0x0000 與 0x03+8k 的 LJMP 中斷向量表,加上核心 opcode
     佔比(LCALL / LJMP / MOV DPTR / MOVX / RET;均勻隨機只會佔 2.3%)
   - **Espressif**:image header 裡的 chip ID 直接寫明是哪顆晶片,所以指令集
     是**讀出來的**,不是猜的;Xtensa 與 RISC-V 兩系也只有這個欄位分得開
   - **UEFI / BIOS**:每個模組都是 PE32+ 或 TE 映像,檔頭的 machine 欄位直接
     寫明 x86-64 / IA-32 / AArch64 / RISC-V
   - 判定互斥:**宣告出來的最優先**(UEFI PE 檔頭、Espressif chip ID),
     其次 Cortex-M(其向量表約束較強),最後才是 MCS-51
2. **Strings 萃取** — 可列印 ASCII 與 UTF-16LE 字串(含檔案 offset)
3. **Embedded standard data** — 結構化偵測(解析並驗證結構,非字串比對):
   VESA E-EDID 區塊(128 bytes、magic + checksum、PnP ID、EDID 版本、monitor
   name descriptor)、DDC/CI MCCS capability string(含 `mccs_ver(x.y)` 版本)
4. **Opacity 判定** — 熵值 / blank-flash run / byte 分佈檢定,區分「可分析的明文
   映像」與「加密或壓縮映像」;判定為 opaque 時,SBOM 會如實記錄「無法列舉」而
   不是含糊地回報「沒有元件」
5. **Signature matching** — 34 個常見嵌入式元件特徵,放在 `signatures/*.json`
   (見〈擴充 signature〉):
   Zephyr、FreeRTOS、mbed TLS、wolfSSL、lwIP、newlib、picolibc、GCC toolchain、
   MCUboot、littlefs、FatFs、CMSIS、TinyCrypt、OpenThread、NimBLE、TF-M、
   STM32 HAL、Nordic nrfx、nRF Connect SDK、Nordic SoftDevice Controller、MPSL、
   Nordic nRF5 SDK(舊版)BLE DFU bootloader、MicroPython,以及 Linux 側的
   BusyBox、OpenSSL、zlib、U-Boot、Linux kernel、Dropbear、OpenSSH、SQLite、
   libcurl、musl、glibc
6. **交付物輸出** — CycloneDX 1.6 JSON(必要時再加 SPDX 2.3 JSON)+ Excel
   證據報告(見下方〈交付物〉)。
   每個 component 帶有:
   - `evidence.identity`(`binary-analysis` technique、confidence 0–0.97、
     命中的 regex + 字串 + offset)
   - `evidence.occurrences`(在 firmware 內的位置)
   - `properties` 的 `fw2sbom:confidence_level`(high / medium / low)
   - 若字串含版本號則填入 `version` 與帶版本的 `purl`
   - metadata 明確標示 `fw2sbom:sbom_type = binary-derived` 與 disclaimer

> **注意**:這是 *binary-derived* SBOM。元件與版本判定為啟發式(evidence-based),
> 可能不完整或有誤;「沒偵測到」不代表「不存在」。confidence 上限刻意設為 0.97。

## 安裝

```bash
git clone <this-project>   # 或直接複製資料夾
cd fw2sbom
chmod +x fw2sbom.py
# 無需 pip 套件;requirements.txt 僅列出選用工具
```

## 使用方法

```bash
./fw2sbom.py <firmware.bin> [options]
./fw2sbom.py --batch <資料夾> [-d 輸出資料夾] [--recursive]
```

| 參數 | 說明 |
|---|---|
| `input` | 要分析的 firmware 映像檔:`.bin`、`.elf`、`.hex`、`.s19`/`.srec`、`.uf2`,或內含一份韌體或一個更新包的 `.zip`(見〈zip 壓縮檔〉) |
| `--member NAME` | 輸入是 zip 而且裡面有多於一份候選映像時,指定要分析的那一個(zip 內的路徑) |
| `--build-map FILE` | 這次 build 的連結器 map(GNU ld `-Map` 或 Keil BL51 `.m51`;可重複)。見〈連結器 map〉 |
| `-o, --output FILE` | SBOM 輸出路徑(預設 `<input>.cdx.json`) |
| `--format {cyclonedx,spdx,both}` | 輸出格式,預設 `cyclonedx`。`both` 由同一次分析產生兩份文件 |
| `--firmware-version VER` | 這份映像所屬的**產品**韌體版本,寫入 SBOM 根 component |
| `--signatures DIR` | 額外載入簽章包(可重複;亦看 `FW2SBOM_SIGNATURES`) |
| `-d, --out-dir DIR` | 一次輸出兩份交付物到 DIR:`<stem>_SBOM.cdx.json` 與 `<stem>_Evidence.xlsx` |
| `--evidence FILE` | 單獨指定 Excel 證據報告的輸出路徑 |
| `--min-str-len N` | strings 最小長度,預設 6(≥3) |
| `--dump-strings FILE` | 另存所有萃取字串(`offset<TAB>string`) |
| `--no-deframe` | 不偵測/不去除封包容器框架,直接分析原始位元組 |
| `--dump-payload FILE` | 另存去框後的 payload(可餵給 binwalk / IDA / Ghidra) |
| `--pretty` | JSON 縮排輸出 |
| `--fail-if-empty` | 未識別出任何元件時以 exit code 2 結束(適合 CI) |
| `-v, --verbose` | stderr 顯示分析過程 |
| `--version` | 顯示工具版本 |
| `--batch DIR` | 分析 DIR 裡的每個檔案(見下方〈批次分析〉) |
| `--recursive` | 搭配 `--batch`,包含子資料夾 |
| `--no-evidence` | 搭配 `--batch`,不產生 Excel 證據報告 |

**Exit codes**: `0` 成功、`1` 輸入/IO/參數錯誤、`2` `--fail-if-empty` 且無元件命中、
`3` `--batch` 時有檔案沒有產生 SBOM。

### 批次分析

CRA 要的是**持續、可重跑**的 SBOM 流程,不是一次性的報告。一個產品線有幾十個韌體
版本,逐個拖是不實際的:

```bash
./fw2sbom.py --batch releases/ --recursive -d sbom/
```

- 每個檔案各自產生 `<名稱>_SBOM.cdx.json`、`<名稱>_SBOM.spdx.json` 與
  `<名稱>_Evidence.xlsx`(批次預設兩種格式都出;`--format` 可改)。
- 另外寫一份 **`batch-summary.csv`**(Excel 直接打開)與 `batch-summary.json`:
  每個檔案的 SHA-256、大小、格式、架構、發行版、元件數、無法分析的區段數、
  耗時、輸出檔名,以及失敗原因。
- **一個檔案失敗不影響其他檔案。** 失敗寫進摘要,exit code 為 `3`,讓 CI 分得出
  「全部成功」與「去看摘要」。
- **同名檔案不會互相覆蓋**:`a/fw.bin` 與 `b/fw.bin` 會得到不同的輸出名。
- 預設輸出到 `<資料夾>/fw2sbom-output/`;重跑時**不會把上一次的輸出當成韌體**。
- 一次分析一個檔案,記憶體用量不會因為檔案多而增加。

## 範例:分析一份 firmware

```bash
./fw2sbom.py firmware.bin -o firmware.sbom.json --pretty -v --dump-strings firmware.strings.txt
```

範例輸出(stderr 摘要):

```
[fw2sbom] 3 component(s) identified -> firmware.sbom.json
[fw2sbom]   mbedtls                version=3.4.0        confidence=0.9  (high)
[fw2sbom]   lwip                   version=2.1.3        confidence=0.97 (high)
[fw2sbom]   littlefs               version=2.8.0        confidence=0.97 (high)
```

SBOM 中單一 component 的 evidence 範例:

```json
{
  "type": "library",
  "name": "mbedtls",
  "version": "3.4.0",
  "purl": "pkg:github/Mbed-TLS/mbedtls@3.4.0",
  "evidence": {
    "identity": [{
      "field": "name",
      "confidence": 0.9,
      "methods": [{
        "technique": "binary-analysis",
        "confidence": 0.9,
        "value": "regex '[Mm]bed ?TLS[ /]v?([0-9]+\\.[0-9]+\\.[0-9]+)' matched 'mbed TLS 3.4.0' at offset 0x1a30"
      }]
    }],
    "occurrences": [{ "location": "firmware.bin", "additionalContext": "first match at offset 0x1a30" }]
  }
}
```

## 封包化映像 (Packetized / ISP-dump firmware)

部分廠商(觸控 IC、MCU ISP 工具等)交付的「韌體檔」其實不是平坦映像,而是燒錄
協定的逐包 dump:一段檔頭之後,是固定長度的記錄不斷重複:

```
[checksum][length][page][sequence][payload chunk]  × N
```

直接對這種檔案做 strings/signature 比對毫無意義 —— payload 每隔數十位元組就被框架
位元組切斷。fw2sbom 會自動偵測並去框,之後所有分析都在還原出的 payload 上進行。

偵測是**通用的,不依賴任何廠商 magic**:掃描 8–256 bytes 的候選 record stride,
要求同時存在「跨所有記錄皆固定的欄位」與「每筆 +1 的計數欄位」——隨機資料與一般
平坦映像不會同時滿足這兩個條件(已用合成測試韌體與 200 KB 隨機資料驗證無誤判)。
接著:

- **length byte 確認** — 若某固定欄位的值剛好等於 payload 寬度,即視為長度位元組,
  這是最強的框架確認證據
- **checksum 欄位驗證** — 以 sum8 / neg-sum8 / xor8 / CRC-8(0x07, 0x31, 0x1D)
  逐一驗證候選欄位;命中即可確定該欄位屬於框架而非 payload
- 若 checksum 演算法無法比對成功(廠商自訂或連 checksum 都被加密),則以位元組分佈
  離群度判斷;仍無法區分時,採用「框架在前」的常見慣例,並在 SBOM 的
  `fw2sbom:container_framing_resolution` 標為 `ambiguous`

去框結果會寫進 SBOM metadata(`fw2sbom:container_*`),包含 stride、檔頭長度、記錄
數、版面配置字串與涵蓋率。

## 加密 / 不透明映像 (Opaque payload)

payload 去框後會做 opacity 判定:

| 指標 | 說明 |
|---|---|
| Shannon entropy | ≥ 7.5 bits/byte 視為不透明,≥ 7.9 與密文無法區分 |
| 最長同值位元組 run | 明文映像必然有大片 `0x00`/`0xff` 空白 flash;run 極短是加密的強證據 |
| chi-square vs uniform | 真隨機約 255;數千代表分佈有偏,較像廠商自訂 block/stream cipher 而非 AES-CBC/GCM |
| 重複的 16-byte 對齊區塊 | ECB 模式或重複 keystream 的跡象 |
| 壓縮容器 magic | gzip / xz / lzma / lz4 / zstd / zip / squashfs / uImage |

同樣地,程式碼讀得到但比對不到任何已知產品時,會記錄一個 `unidentified-code` 元件
(`fw2sbom:unidentified_code`),附上映像裡的版本文字供向供應商查詢;這些文字只是引用,
不會當成元件版本。

判定為 opaque 時,SBOM **不會**只是空的:會產生一個 `firmware` 型別的 opaque
component(帶 payload 的 SHA-256/SHA-1/MD5、entropy 等 evidence,confidence 0.0),
並在 metadata 加上 `fw2sbom:opacity_disclaimer`,明確說明「內容加密,靜態分析無法
列舉元件,需向供應商索取明文映像或原廠 SBOM」。這在 CRA 供應鏈場景很重要:
「無法分析」與「沒有元件」必須是兩件不同的事。

範例(加密的觸控控制器韌體):

```
[fw2sbom] container: 36-byte records, 120-byte file header, 10319 records, 4B framing + 32B payload
[fw2sbom] container layout: [checksum/address?][const 0x20][page index][seq +1/record][payload x32]
[fw2sbom] container length byte: column 1 = 0x20 == payload width
[fw2sbom] de-framed 330208 payload bytes (41398 bytes of framing/header removed)
[fw2sbom] payload verdict: opaque (entropy 7.992 bits/byte)
[fw2sbom] payload is OPAQUE (opaque) - static component identification is not possible:
[fw2sbom]   - Shannon entropy 7.992 bits/byte
[fw2sbom]   - longest identical-byte run 3
[fw2sbom]   - no blank-flash runs (longest run 3); an unencrypted image always contains long 0x00/0xff stretches
[fw2sbom]   - 338 repeated 16-byte aligned block(s): possible ECB-mode or repeating-keystream encryption
[fw2sbom] recorded as a single opaque component; obtain a plaintext image or the vendor's SBOM to complete it
```

## Linux 裝置韌體 (router / gateway / NVR)

MCU 映像是一整塊平坦資料,掃字串就能找到所有東西。Linux 裝置映像不是:它是
一個開機檔頭、一段壓縮過的 kernel、再一個壓縮過的根檔案系統,而**所有值得寫進
SBOM 的東西都在壓縮區段裡面**。對原始位元組做字串掃描會得到零個元件 —— 這正是
本工具在 v1.6.0 對一台真實 router 給出的結果:判定正確(「compressed」),SBOM
完全是空的。

v1.7.0 起會走訪容器:

```
[fw2sbom] segment 0x00000000 U-Boot uImage header (Linux/mips) (expanded)
[fw2sbom] segment 0x00000040 Linux kernel (lzma) (expanded)
[fw2sbom] segment 0x0023ec0d SquashFS 4.0 (xz) (read)
[fw2sbom] distribution: OpenWrt 22.03.4 r20123-38ccc47687
[fw2sbom] 359 package(s) from /usr/lib/opkg/status (opkg), 359 with exact versions
[fw2sbom] 366 component(s) identified
```

| 來源 | 取得什麼 | Confidence |
|---|---|---|
| uImage 檔頭 | OS、架構、壓縮方式;OpenWrt 會把 kernel 版本寫進 name 欄位 | — |
| 解壓後的 kernel | `Linux version`、GCC、binutils 版本 | 0.9–0.97 |
| SquashFS rootfs | 檔案清單 | — |
| `/etc/openwrt_release`、`/etc/os-release` | 發行版名稱與版本 | 0.97 |
| **套件資料庫** | **每個已安裝套件的精確版本** | 0.97 |
| 套件 `.control` 記錄 | 宣告的授權、上游來源、宣告的相依、廠商自訂的 CPE | 0.97 |
| **rootfs 內的 ELF** | 指令集、`DT_NEEDED` 實際連結關係、kernel module 的 `.modinfo` | — |

Linux 映像沒有向量表可以辨認,**指令集是從 rootfs 裡的 ELF header 讀出來的**。
依賴關係有兩個獨立來源:套件管理員宣告的 `Depends`(意圖),與 linker 寫進每個
binary 的 `DT_NEEDED`(實際連結的證據);兩者都沒有的套件就沒有出邊,不會替它
編一條。

`CPE-ID` 是 OpenWrt 自己在 `.control` 裡標註的,涵蓋與 CVE 最相關的那批套件。
fw2sbom **讀取**這個宣告並轉成 CPE 2.3,標記 `cpe_source =
declared-in-package-database` —— 這與「猜一個 CPE 出來」是兩回事。

最後一項是 Linux 韌體 SBOM 品質的主要來源。`/usr/lib/opkg/status`(以及 dpkg、
apk 的對應檔案)不是啟發式猜測,而是套件管理器自己的安裝紀錄。一份 14 MB 的
router 映像可以得到三百多個帶精確版本的元件。

### 支援與不支援

| | 狀態 |
|---|---|
| 容器 | U-Boot legacy uImage、FIT;UBI;Android sparse image;Android boot、Trident、TRX / CHK / SHRS / BNEG / FRM;MBR / GPT 分區表;任意位置的壓縮區段(內容若是映像會再走訪一層) |
| 解壓 | gzip、xz、lzma、bzip2(全部 stdlib) |
| 未支援解壓 | lzo、lz4、zstd —— **會明確報告「未展開」並指名演算法**,不會靜默跳過 |
| 檔案系統 | SquashFS 4.0(gzip / xz / lzma 壓縮)、SquashFS 3.x(兩種位元組序)、CramFS、JFFS2、UBI / UBIFS、initramfs(cpio newc)、ext2/3/4、YAFFS2 / YAFFS1 |
| 未支援檔案系統 | ROMFS、FAT、NTFS、F2FS |
| 套件資料庫 | opkg、dpkg、apk |

### 對不可信輸入的處理

韌體來自客戶與供應商,不能假設它是善意的。SquashFS reader 對深度、entry 數、
單檔大小與總解壓量都設了上限,並且做目錄迴圈偵測 —— 一個惡意構造的映像不可以
讓分析器當掉、耗盡記憶體或無限遞迴。**任何一處讀不下去都不會拋例外**:會記錄
一筆警告、回報讀得到的部分,並在 SBOM 的 segment 屬性裡寫明哪裡讀不到。
「這個映像有一部分讀不了」本身是一項發現,traceback 不是。

## SBOM 格式:CycloneDX 與 SPDX

```bash
./fw2sbom.py firmware.bin --format both -d sbom_output/ --pretty
```

兩份文件由**同一次分析**產生,所以不可能互相矛盾。

| | CycloneDX 1.6 | SPDX 2.3 |
|---|---|---|
| 每個元件的 confidence | `evidence.identity[].confidence`(結構化) | `annotations`(純文字) |
| 命中的 regex / 字串 / offset | `evidence.identity[].methods[]`(結構化) | package `comment`(純文字) |
| purl | `purl` 欄位 | `externalRefs`(`referenceType: purl`) |
| 加密 payload | `firmware` 型別 component,confidence 0.0 | package,`versionInfo: NOASSERTION` + annotation |
| 沒有版本的原因 | `fw2sbom:version_unavailable_reason` | annotation |

CycloneDX 有為「binary-derived SBOM」而設的 `evidence` 物件,SPDX 2.3 沒有對應
欄位。所以 SPDX 版的證據只能放進 `comment` 與 `annotations` —— 人看得到,機器大
多看不到。**兩者不一致時以 CycloneDX 為準**,這句話也寫在 SPDX 文件本身的
`comment` 裡,拿著單一檔案的人不必猜。

之所以仍然輸出 SPDX:部分客戶與稽核方指名要它。一個他們吃得下的格式,勝過一個
更好但他們吃不下的格式。

## 交付物 (Deliverables)

```bash
./fw2sbom.py firmware.bin -d sbom_output/ --pretty
```

產出兩個檔案:

| 檔案 | 對象 | 內容 |
|---|---|---|
| `<stem>_SBOM.cdx.json` | 機器 / 供應鏈工具 | CycloneDX 1.6,每個 component 帶 evidence 與 confidence |
| `<stem>_SBOM.spdx.json` | 指名要 SPDX 的下游 | SPDX 2.3(`--format spdx` 或 `both`) |
| `<stem>_Evidence.xlsx` | 人 / 稽核 | 7 張工作表的證據與信心報告 |

Excel 報告的工作表:

| 工作表 | 內容 |
|---|---|
| **Summary** | 檔案識別(MD5/SHA-1/SHA-256/SHA-512)、大小、熵值、指令集、payload verdict、容器去框資訊、各項統計、SBOM 政策與限制聲明 |
| **Candidate Components** | 偵測到的元件 **以及所有掃描過但未命中的簽章**(status / confidence % / 是否進入 SBOM / offset / 證據) |
| **Evidence Register** | 逐條原始觀察:offset、證據、解讀、信心 %。包含被判定為誤報的弱 magic 命中 |
| **EDID Profiles** | 每個 EDID 區塊:廠商 PnP ID、product code、序號、週/年、EDID 版本、extension 數、monitor name、區塊 SHA-256(僅在偵測到 EDID 時出現) |
| **Bank Analysis** | 逐 64 KiB bank 的熵值、0xFF/0x00 佔比、字串數、SHA-256 |
| **Scan Coverage** | 掃描覆蓋率:每個 container/filesystem magic 與每個軟體簽章的 validated / raw hit / 狀態 |
| **CycloneDX Summary** | SBOM 的 specVersion、serialNumber、root bom-ref、各類 component 計數 |

### 為什麼要有負面證據

「掃描過 BusyBox、OpenSSL、U-Boot、Linux kernel … 全部未命中」本身就是一項發現;
沉默不是。CRA 供應鏈場景下,稽核方需要知道**你找過什麼**,而不只是**你找到什麼**。
同理,弱 magic 命中(例如 576 KB 檔案裡 2-byte JFFS2 magic 隨機撞中 4 次)會如實
列出並標記為「已驗證為誤報」,而不是默默丟棄。

### Excel 是用 stdlib 寫的

`.xlsx` 本質是一包 XML 的 zip,所以 `evidence_report.py` 用 `zipfile` 直接產生,
**不需要 openpyxl 或任何 pip 套件**。這保住了 fw2sbom「零依賴」的特性,portable
套件也不會因此變大或需要額外附帶什麼。

## 8-bit MCU 韌體 (MCS-51 / 8051)

顯示控制器、monitor scaler、觸控 IC 等大量使用 8051 核心。這類映像有兩個特性會讓
只認 ARM 的工具給出誤導性結果:

- **沒有 Cortex-M 向量表**,舊版會回報「未偵測到」然後就無下文
- **熵值天生偏高**:密集的 8051 code(3-byte 指令、操作元變化大)常達 6.8–7.3
  bits/byte,會被單純的熵值門檻誤判成「packed / 部分壓縮」

fw2sbom 以中斷向量表 + opcode 佔比正面識別 MCS-51;**一旦指令集被正面識別,
opacity 判定即直接定為 plaintext**,不再依賴熵值門檻。

映像大小若剛好是 64 KiB 的整數倍,會註明它是幾個 bank 的 bank-switched 映像 ——
連結器 map 是以「bank + 位址」定位程式碼的,這個數字對得上才談得下去。

這類映像幾乎沒有字串,簽章比對能找到的通常只有內嵌的 EDID / MCCS。**完整的元件
清單在連結器 map 裡**,見下一節。

## 裸機 MIPS (big-endian) 與舊版 SquashFS

Realtek RTD / RLX 這類顯示與影音 SoC 的韌體是 big-endian MIPS,跑自己的 RTOS 而
不是 Linux:前面一小段明文 loader,後面是 gzip 壓縮的主程式,資源檔放在一個
SquashFS 裡。三件事各自處理:

- **指令集**:數映像開頭 256 KiB 內、對齊 4 bytes 的函式返回指令(`jr $ra`,
  `0x03e00008`),4 個以上即識別為 `MIPS (big-endian)`。這是一個固定的 32-bit 值,
  隨機資料裡約每 40 億個 word 才撞中一次。
- **MIPS 的識別不會把整份映像定為 plaintext。** 向量表可以替一整份平坦映像作保,
  一段明文 loader 不行 —— 它後面載入的東西可以是壓縮或加密的,所以熵值判定照常
  進行。
- **SquashFS 3.x**(big-endian 的 magic 是 `sqsh`)讀得出來,兩種位元組序都支援。它與
  4.0 不只是位元組序不同:inode 與目錄項是 C 編譯器排出來的 **bitfield**,big-endian
  由最高位排起、little-endian 由最低位排起。以一份真實顯示控制器的映像驗證:217 個
  檔案、21.9 MB,與建置時的原始檔案**逐位元組比對零差異**。
- **SquashFS 1.x / 2.x,以及用 LZMA 打包的 3.x** 不讀取(3.x 的 superblock 沒有壓縮
  方式欄位,廠商的 LZMA 變體只能從「不是 zlib」看出來)。superblock 仍足以說明這一段
  是什麼、有多長、宣告了幾個 inode,所以會記為 opaque 元件並附上原因,而不是「未識別
  區段、熵值像密文」。讀不到與認不出是兩件事。
- **一份映像可以有好幾個壓縮流。** 壓縮流自己會說在哪裡結束,之後的位元組屬於下一段。
  以前把第一個流當成佔到檔尾,跟在後面的(例如開機 logo)就沒有任何提示地消失。gzip
  檔頭若記了原始檔名(`av_core.img`),會寫進區段標籤。

主程式解壓後照常比對簽章;為這類映像新增了 `libjpeg`(IJG 的 `JVERSION` 字串,
例如 `6b  27-Mar-1998`)與 `squashfs-tools`(內建的 unsquashfs 讀取程式)兩個簽章。

**非 Linux 韌體裡的 Linux USB stack**(`linux-usb-host`):這類韌體常把 kernel 的 EHCI /
OHCI / mass storage 驅動整套搬進自己的 RTOS,kernel 的 CVE 因此適用於一個不跑 Linux 的
裝置。映像裡有驅動名稱與 kernel 開發者的郵件地址,但沒有 kernel 版本,所以版本留空並
說明原因。映像本身就是 Linux 時不會另外列出 —— 簽章的 `part_of` 欄位宣告它屬於
`linux-kernel`,有整體就不重複列部分。

**Keil C51 runtime**(8051):8051 映像不會印出工具鏈版本字串,但 reset vector 跳到的
地方就是 Keil 隨附的 `STARTUP.A51`,那是固定的一串指令(清 IDATA、清 XDATA、設定
SP)。只在 reset vector 的目標位址比對,同樣的位元組出現在別處不算證據。版本要從
`.m51` 取得。

## 連結器 map (`--build-map`)

連結器 map 逐一列出連結進映像的 object 檔。對沒有套件資料庫、幾乎沒有字串的
韌體,它是**唯一完整的清單**:版本字串只涵蓋少數會把自己印出來的函式庫,而掃描
原始碼會報出根本沒連結進去的程式碼。

```bash
./fw2sbom.py flash.img --build-map av_core.map -d out/
./fw2sbom.py RL6410_Project.bin --build-map RL6410_Project.m51 -d out/
```

支援 GNU ld 的 `-Map` 輸出與 Keil BL51 的 `.m51`。

### 先確認是不是同一個 build

map 是對**某一次** build 的陳述。隔壁版本的 map 會斷言這份映像未必含有的元件,
所以採用之前會先核對:把映像裡的呼叫指令(MIPS 的 `jal`、8051 的 `LCALL`)解出來,
看目標位址有多少落在 map 記錄的函式起點上。

| 結果 | 條件 | 處理 |
|---|---|---|
| `match` | 50% 以上的呼叫對得上 | 採用,confidence 0.95 |
| `mismatch` | 不足 50% | **完全不採用**,SBOM 與畫面都明講這份 map 來自另一個 build |
| `unverified` | 沒有該指令集的解碼器(例如 ARM),或解出的呼叫少於 50 個 | 採用,但 confidence 降為 0.6 並註明未經核對 |

實測:同一個 build 的 map 得 83%(8051)與 93%(MIPS);同一專案相鄰 build 的 map
只有 5%。映像若經壓縮,map 會同時與解壓後的內容核對 —— map 描述的是載入後的程式。

### map 能說什麼、不能說什麼

- 函式庫由**只有它才有的 object 檔**辨認(zlib 的 `inflate` / `inftrees` /
  `adler32` …),而且要有足夠多個**來自同一個 archive** 才算數。應用程式自己的
  `crc32.o` 不是 zlib。
- 映像本身已經認出的元件(例如字串比對找到的 zlib 1.2.3)不會重複出現:map 成為
  同一個元件的第二項獨立證據。只有 map 知道的元件(libgcc、FDLIBM、Keil C51
  runtime、取自 Linux 的 USB host driver)才新增,evidence class 為 `build-map`。
- **map 只記檔名,不記版本。** 除了路徑裡帶版本的 toolchain runtime(libgcc),
  只靠 map 找到的元件沒有版本,並寫明原因。
- 沒有歸屬到已知元件的 object 不會被丟掉:依來源 archive 統計後寫進
  `fw2sbom:build_map_unattributed_objects`,那是要與供應商逐項確認的清單。
  要認得新的函式庫,在 `build_map.py` 的 `LIBRARIES` 加一項。

## zip 壓縮檔

供應商交付的往往是一個 zip:韌體之外還有 SBOM、release note,有時連整包原始碼。
照原樣分析,zip 只是一整塊壓縮資料(「opaque」—— 正確但沒有用);全部解開來掃
更糟,報出來的是 build 工具與原始碼樹,兩者都不在裝置裡。

所以輸入是 zip 時,會挑出**那一份韌體**,當成單獨交付的檔案來分析:

- 依副檔名排除文件、原始碼、巢狀壓縮檔;排除 Windows / x86 執行檔(燒錄工具)。
- 剩下的逐一檢查是否為可辨識的韌體(可轉換的格式、識別得出的指令集、開頭的
  boot / 檔案系統檔頭)。**剛好一份** → 分析它。
- **多於一份,或一份都認不出但候選不只一個** → 不猜,列出候選,用 `--member`
  指定(網頁則請單獨上傳那個檔案)。
- SBOM 描述的是韌體本身(名稱、hash、offset 都是它的),並以
  `fw2sbom:delivered_in_archive` 記錄它來自哪個壓縮檔、其餘幾個檔案未分析。

只開 zip。tar 沒有壓縮,原本的走訪就看得穿;7z 在標準函式庫沒有 reader,會明講
請先解壓。zip 裡的壓縮檔除了下面的「更新包」以外不會打開(通常是原始碼包),但會以
`fw2sbom:archives_not_opened` 列名 —— 沒看過與沒有東西是兩回事。

### 更新包:一個 zip,很多份映像

電視、看板、閘道器的更新包裡,韌體不是其中一份,而是**全部**:每個分割區一份映像,加上
一支把它們寫進去的安裝腳本。證據就是那支腳本 —— 同一個 zip 裡的 shell script 點名了兩份
以上的映像,就把**它點名的那些**全部分析,合成一份 SBOM。原始碼樹沒有這種腳本,所以仍然
會請使用者選擇。更新包本身常常又包在另一個 zip 裡,這種情況會打開一層。

- 每個元件以 `fw2sbom:found_in_images` 註明在哪一份映像找到;每份映像的大小與 SHA-256
  記在 `fw2sbom:package_image`。
- 內容相同的映像(recovery 的 A / B 兩份)只讀一次,並註明與哪一份相同。
- 更新包旁邊另外放著的韌體不會混進來,但會列名;若與包內某一份相同也會說明。
- 熵值與指令集不對 zip 本身量測(那只是在描述 deflate),而是逐份映像判定。

## Android sparse image 與電視 SoC

很多不跑 Android 的裝置也用 Android 的 bootloader,於是分割區以 **sparse image**
(`3a ff 26 ed`)交付:只存有內容的區塊,空洞省略。直接掃,裡面的檔案系統位移全部不對,
結果是「沒有元件」。`sparse.py` 把它呈現成原本的分割區而**不展開** —— 512 MB 的分割區
只佔檔案本身的 14 MB,ext4 reader 直接在上面讀。內容不是可讀的檔案系統、又大到不能展開
的,記為 opaque 並說明原因。

`ANDROID!` boot image、Trident 的 kernel 檔頭(含 kernel command line)與 `MIPSIMG!`
協同處理器韌體包(列出表內的模組名稱)也認得。

## 16-bit x86

較舊的顯示控制器以 80186 為核心。函式開頭 `push bp; mov bp, sp` 與 32-bit x86 相同,
分得開的是 **far return**:兩者都要有相當數量才識別為 `x86 (16-bit, real mode)`,
隨機資料與 32-bit 程式碼都不會撞中。這類韌體通常沒有任何開源元件的字串,
結果是一份只有 metadata 的 SBOM —— 而且明講是明文、讀得到。

## 同一個元件,兩個版本

一台裝置可以同時帶著同一個函式庫的兩個版本:共用的 `libz.so.1.2.8`,以及某支程式靜態
連結進去、沒有人重建過的 1.1.4。以前每個名稱只留一個版本,另一個 —— 往往是有漏洞的
那個 —— 就不見了。現在**每個明確讀到的版本各自是一個元件**。沒有寫明版本的出現位置不會
被算成某個版本,而是記在 `fw2sbom:also_found_without_a_clear_version`;只在文字檔(說明、
設定)裡提到的版本不另立元件。

第二個檔案系統(A/B 系統的另一半、recovery、應用程式分割區)的套件資料庫與發行版檔案
也會讀取。

簽章掃描有上限(單檔 32 MiB、每個檔案系統 512 MiB),避免惡意映像拖垮分析;因此沒有掃描
的檔案會以 `fw2sbom:files_not_scanned` 列出數量、大小與檔名。

## ESP32 / Espressif 韌體

ESP32 系列佔 IoT 裝置很大一塊,而它的韌體既不是平坦的 MCU 映像,也不是 Linux
映像。把整個檔案當一團 blob 掃,結果跟拿 router 韌體這樣掃一樣差。

**兩種輸入都認得:**

| 輸入 | 結構 | 切法 |
|---|---|---|
| Application image(OTA 檔) | 24-byte header + 各自帶載入位址的 segment | header 與每個 segment 各自一段 |
| 整顆 flash dump / factory 檔 | 0x1000 的 second-stage bootloader + 0x8000 的 partition table | **依 partition table 切**——那張表才是裝置自己用的地圖 |

**兩件事的證據品質跟別的不一樣——它們是宣告出來的,不是比對出來的:**

- **晶片型號**:header 的 chip ID 欄位直接寫明 ESP32 / S2 / S3 / C2 / C3 /
  C5 / C6 / H2 / P4,連帶指令集(Xtensa LX6 / LX7 或 RISC-V)。沒有任何熵值或
  opcode 統計分得開 Xtensa 跟 RISC-V,但這個欄位分得開。表上沒有的新型號會照實
  報 `unknown chip 0xNNNN`,不會硬湊一個名字。
- **ESP-IDF 版本**:ESP-IDF 會把 `esp_app_desc_t` 寫在第一個 segment 開頭,裡面
  有 IDF 版本、專案名稱、應用版本、build 日期時間、以及原始 ELF 的 SHA-256。
  這是結構欄位,不是剛好命中 regex 的字串,所以 confidence 跟套件資料庫同級
  (0.97),`fw2sbom:evidence_class = esp-idf-app-descriptor`。

**空欄位就是空欄位。** 真實的 build 常常只填一部分——公開的 Tasmota 映像就只填
`idf_ver`,`version` / `project_name` / `date` 全部留空。留空的欄位一律當作「沒有
這項資訊」,不會變成一個版本是空字串的元件(那比沒有元件更糟,因為 CVE 比對會
當真)。

驗證用的不是只有合成 fixture:ESP32 與 ESP32-C3 的公開 Tasmota 映像、以及一份
完整的 factory flash 映像都實際跑過。也因此才發現真實的 partition 佈局不一定照
教科書走(Tasmota 用 `safeboot` 而不是 `factory`)。

```
[fw2sbom] Espressif ESP32-C3 (RISC-V), entry 0x40381650
[fw2sbom] architecture: RISC-V (ESP32-C3)
[fw2sbom]   esp-idf   version=5.5.4.260407  confidence=0.97 (high) [declared in the image header]
```

> ESP-IDF 本身帶了 mbedTLS、lwIP、FreeRTOS 等元件,但**版本不會憑 IDF 版本推導
> 出來**。如果映像裡沒有這些元件自己的字串(release build 常常被剝掉),SBOM 就
> 不會有它們——這是「沒讀到」,不是「不存在」。

## 廠商外層容器 (Vendor containers)

消費級 router 的韌體下載檔很少是裸映像,而是映像前面加了廠商自己的檔頭:一個
magic、一個長度、一個 checksum,有時再加機型識別與簽章。檔頭很小,後面的 payload
就是我們本來就讀得懂的韌體 —— 所以一個 `.trx` 檔與一份完整 SBOM 之間,差的只是
「知道要跳過 32 個位元組」。

| 容器 | Magic | 常見於 |
|---|---|---|
| **Broadcom TRX** v1 / v2 | `HDR0` | Netgear、Linksys、Asus、Buffalo,以及它們的 OpenWrt build |
| **Netgear CHK** | `*#$^` | Netgear(裡面通常包一個 TRX) |
| **D-Link SHRS** | `SHRS` | D-Link |
| **Instar BNEG** | `BNEG` | Instar IP camera |
| **Moxa FRM** | `*FRM` | Moxa 工業閘道器 |

**這個模組刻意寫得很薄:它不解壓任何東西。** 它辨識容器、記錄檔頭說了什麼、把
檔頭那幾十個位元組標記為已解釋,然後**其餘交給原本的流程** —— 壓縮區段掃描找到
kernel、檔案系統掃描找到 rootfs。在這裡重做一次只是重複已經正確的程式碼。

兩件它不會做的事:

- **不猜 payload 位置。** 樣本裡讀不出佈局的檔頭,會報成「認得但未解析」,而不是
  切在一個看起來合理的邊界。切錯位置不會大聲失敗,它只會讓後面每一項發現都偏移
  幾個位元組,然後安靜地產生一堆垃圾。
- **不假裝加密的 payload 讀得到。** D-Link SHRS 在實機上是加密的。認得外層容器
  不會改變這件事,payload 照樣要經過 opacity 判定,而判定結果是「讀不到」——
  那才是真話。

```
[fw2sbom] vendor container: Netgear CHK > Broadcom TRX v2 (board U12H139T01_NETGEAR)
```

## CramFS

CramFS 是很多小型 Linux 裝置在 router 用 SquashFS 的位置上用的東西:攝影機、機上盒、
較舊的閘道器 —— 任何 root 檔案系統在 build 時就固定、而且小到不需要 SquashFS 那套
複雜機制的裝置。

`cramfs.py` **提供與 `squashfs.SquashFS` 完全相同的介面**,所以後面全部照跑:套件
資料庫讀取、ELF 依賴分析、逐檔簽章掃描 —— 一行都不用改。

兩個會讓天真的 reader 出錯的細節:

- **兩種位元組序都存在,而且欄位會跟著翻。** inode 把 mode/uid、size/gid、
  namelen/offset 打包進三個 32-bit word。把 word 讀成 big-endian 還不夠 ——
  裡面的欄位也在另一端。只翻 word 不翻欄位的 reader 會得到幾 MB 的檔案大小與
  零長度的檔名,看起來像映像壞掉,其實是自己寫錯。
- **長度的單位不是位元組。** `namelen` 數的是 4-byte 單位,`offset` 也是。把任何
  一個當成位元組數,就會走進映像中間。

驗證方式值得一提:公開樣本**同樣的內容有 LE 與 BE 兩份**,所以兩個 decoder 是
互相驗證,不只是各自對照規格書。12 個變體(兩種位元組序 × 新舊 mkcramfs ×
crc_swap × padded)全部讀出**完全相同**的檔案清單與內容。

## JFFS2(以及 LZO)

JFFS2 是裝在 raw NOR / NAND flash 上的**可寫**檔案系統:OpenWrt router 的 overlay、
大量攝影機與工業裝置的設定與應用程式分區。SquashFS 與 CramFS 是一次建好、整份寫入;
JFFS2 則是一份**日誌** —— 檔案每改一次就追加一批節點,每一段的最新版本勝出。所以一個
檔案不在任何一個固定位置,而是由所有曾經寫過它某一部分的節點**重新組出來**。

這決定了 reader 的寫法,比規格書本身更重要:

- **檔案按版本從節點重組。** 每個資料節點帶 offset、長度與版本號;重疊時新版蓋掉
  舊版。公開樣本裡一個 26 bytes 的檔案就被拆成 offset 0 與 22 兩個節點 —— 只取第一個
  節點的 reader 會把 26 bytes 的檔案讀成 22 bytes。
- **刪除檔案也是寫一個節點。** 指向 inode 0 的目錄項就是 unlink。忽略它,就會把裝置
  刪掉的每個檔案都復活 —— SBOM 列出裝置上根本不存在的軟體,而且下游完全察覺不到。
- **沒有 superblock。** 唯一判斷一段區域是不是 JFFS2 的方法是它解得開,所以每個節點
  頭的 CRC 都會驗證:`0x1985` 只有兩個位元組,在壓縮資料裡出現的次數足以造成誤判。

**裝置 flash dump 通常同時有唯讀 rootfs 與後面的 JFFS2 overlay。** 只有第一個檔案系統
會被當成 rootfs 深入分析(套件資料庫、ELF 依賴),但 **overlay 裡的檔案一樣會逐一掃描**
—— 出廠後才安裝的套件就在那裡。

### 壓縮

| 壓縮 | 狀態 |
|---|---|
| none / zero / zlib / rtime | 讀取,公開樣本驗證 |
| **LZO** | 讀取 —— 透過 `lzo.py`,純 Python 實作(標準函式庫沒有 LZO) |
| LZMA | 讀取,參數依 kernel 原始碼(lc=0, lp=0, pb=0);**沒有公開樣本可驗證** |
| rubin / dynrubin | 報告為讀不到(歷史格式,預設不啟用) |

**LZO 是用差分測試驗證的,不是只靠樣本。** 公開 JFFS2 樣本裡唯一的 LZO 串流只有
9 bytes,幾乎沒有覆蓋到任何指令。所以 `lzo.py` 是對照 **lzokay**(一個獨立的 C++
實作)做差分測試:開發時跑了 258 個輸入、5.9 MB 的 LZO(其中 240 段是真實 router、
BIOS、ESP32 韌體內容),**零差異**。repo 裡的 `tests/lzo_vectors.json` 收錄一組刻意
挑選、**合起來覆蓋全部指令種類**的參考串流,測試會檢查覆蓋率本身,避免有人改了向量
而悄悄漏掉某條路徑。

## UBI / UBIFS

NAND flash 上的韌體很少直接就是一個檔案系統,而是 **UBI**:一連串實體 erase block,
每塊帶兩個小檔頭,說明它屬於哪個 volume 的第幾個邏輯區塊。真正的內容在 volume 裡 ——
OpenWrt NAND router 上是 kernel、SquashFS rootfs 與 UBIFS overlay;攝影機上常見是
設定 volume 與應用程式 volume。**UBIFS** 是住在 UBI volume 裡的可寫檔案系統。

### UBI:先把 volume 拼回來

- **Volume 由散落的 erase block 重組。** Wear leveling 把區塊放在任何位置;同一個
  邏輯區塊出現兩份時,**sequence number 較新的勝出**,與裝置上的行為一樣。
- **UBI 先於檔案系統掃描。** 一個 UBI volume 裡的 SquashFS,在原始映像上每 128 KiB
  就被 erase-block 檔頭打斷一次;直接在原地讀,superblock 打得開,但第一個 block
  之後讀到的全是檔頭。所以 UBI 先認領自己的範圍,volume 拼好之後再交給原本的走訪
  —— SquashFS / CramFS / kernel 一律照在 UBI 外面時的讀法處理。
- **根檔案系統依內容選,不依位置。** Volume 按編號排列,「configuration」可能排在
  「rootfs」之前。有 `/etc/os-release`、套件資料庫、`/bin/busybox` 等標記的那一個才
  當成 rootfs;其餘檔案系統的檔案照樣逐一掃描。
- **缺少或被截斷的區塊如實報告**,並以抹除狀態(0xFF)填補,不會把缺口合起來 ——
  合起來會讓 volume 後面每一個位元組都錯位。
- 每個檔頭的 CRC 都驗證;volume table 逐筆驗證自己的 CRC(空欄位照字面讀就是垃圾)。

### UBIFS:走 index,不掃節點

UBIFS 跟 JFFS2 一樣是一串節點,但它有一棵 **index**(B+ tree,根在 master node),
由 index 決定哪些節點才是檔案系統。這個 reader **走 index 而不是掃描所有節點**:
掃描會看到每個節點曾經寫過的每一個版本,包括已經刪除的檔案;index 只看到最後一次
commit 時檔案系統裡有的東西。把已刪除的 binary 復活進 SBOM 是下游完全察覺不到的
錯誤,走 index 讓它根本不可能發生。

代價如實說明:**最後一次 commit 之後寫入 journal 的變更不會重播。** mkfs.ubifs 產生
的映像(韌體 release 就是這種)沒有 journal 可重播;從運行中裝置讀出的 dump 可能有。

| 壓縮 | 狀態 |
|---|---|
| none / zlib | 讀取 |
| **LZO** | 讀取,透過 `lzo.py`;公開樣本中 **706 個真實 LZO 資料節點**逐一解出宣告的大小 |
| zstd | Python 3.14 以上讀取;**套件內附的 3.12 讀不到**,會逐檔報告為 opaque 元件並寫明原因 |

**讀不到的檔案不再默默消失。** 以前任何檔案系統裡解壓失敗的單一檔案都只是被計數
略過 —— 它沒被掃描,卻也沒出現在 SBOM 的任何地方。現在每個有檔案讀不到的檔案系統
都會產生一個 opaque 元件,列出是哪些檔案、為甚麼讀不到。

**Index 讀不到時,整個 volume 記為 opaque,不是空白。** 公開樣本裡一個被截斷的映像,
其 rootfs volume 的 index 根落在截斷點之後;報告會寫明「index 根在邏輯區塊 15,
映像只有 0-8」,而不是把它判定為抹除過的 flash。

驗證:unblob 專案公開的 UBI / UBIFS 樣本(MIT),加上自建 fixture —— 內含已刪除但
節點仍在 flash 上的 binary、兩層 index、四種壓縮、以及 rootfs 不排第一個且區塊順序
打亂、同一邏輯區塊有新舊兩份的 UBI 映像。

## FIT 與 initramfs

**FIT**(Flattened Image Tree,`.itb`)已取代大部分 ARM 與較新 MIPS 板子上的
legacy uImage:MediaTek Filogic 的 OpenWrt 映像、Qualcomm IPQ 閘道器、很多攝影機。
它是一棵 device tree(和 `.dtb` 同一種二進位格式),每個節點描述一個 bootloader
要載入的映像 —— kernel、device tree、ramdisk、root filesystem —— 並寫明它是甚麼、
給哪個架構、用甚麼壓縮,以及它自己的 hash。

所以 FIT 是**會自我描述的容器**,`fit.py` 只是把這份描述讀出來並加以查核:

- **每個映像的位置。** 資料可以在樹裡面(`data` 屬性),也可以在樹後面
  (`data-position` 從 FIT 起點算、`data-offset` 從樹的結尾算)。OpenWrt 的
  sysupgrade 映像放外面,initramfs 映像放裡面,兩種都讀。
- **宣告的壓縮方式。** 這在實務上很重要:一個 FIT kernel 的 LZMA 串流第一個位元組
  可以是 0x6d 而不是魔數掃描找的 0x5d。OpenWrt 23.05.5 的 recovery 映像就是這樣 ——
  沒有 FIT 支援時整個 3.7 MB kernel 被判為 opaque,連 Linux 版本都找不到。
- **Hash 重新計算。** FIT 帶的 crc32 / sha1 / sha256 等全部重算;不符就報告「建置後
  遭損毀或修改」。簽章只記錄存在,不驗證(需要廠商的公鑰)。
- **架構由 kernel 映像宣告**,優先於任何統計推測。
- Device tree 的 `model` 會寫進 SBOM(例如 *Xiaomi Mi Router AX3000T*)。

### initramfs(cpio)

很多嵌入式 Linux 的整個 root filesystem 是一個 **initramfs**:OpenWrt 的 recovery /
initramfs 映像、FIT 的 ramdisk、以及大量**把 userland 直接編進 kernel** 的攝影機韌體。
它是 newc 格式的 cpio,幾乎一定有壓縮。`cpio.py` 讀它,並處理 kernel 會處理、
天真的 reader 會漏掉的三件事:

- **多個 archive 首尾相接**(例如前面先放 CPU microcode)。只讀第一個,只會找到幾個
  韌體檔,找不到 userland。
- **Hard link 的資料只存在最後一個項目**,前面的大小是 0。
- **同一路徑較後的項目覆蓋較前的**,和 kernel 依序解開時一樣。

initramfs 會在三個地方被找到:FIT 的 ramdisk、解壓出來剛好是 cpio 的壓縮區段、
以及**解壓後的 kernel 內部**(原樣或再壓縮一次)。每個 kernel 都帶一個只有 `/dev`、
`/dev/console`、`/root` 的預設 initramfs —— 沒有任何檔案,不當成檔案系統。

### OpenWrt 映像 metadata

OpenWrt 在 sysupgrade 映像**結尾**附加 build 系統寫的 JSON:發行版、版本、revision、
target、board、支援的裝置。即使 rootfs 讀不到,它也能說明這是哪一版韌體。會以
`fw2sbom:openwrt_image_*` 寫進 SBOM。它的 CRC 不是單純的 CRC-32,在未能以樣本確認
演算法之前**不宣稱已驗證**。

驗證:OpenWrt 23.05.5 官方 release 映像(Xiaomi AX3000T),兩種 FIT 形狀各一,
SHA-256 與 OpenWrt 公佈的 `sha256sums` 一致;兩個映像裡**每一個 hash 都驗證通過**。
Recovery 映像由 9 個元件(大多是沒有版本的字串比對)變成 154 個,包括 147 個 opkg
套件與 Linux 5.15.167。

## ext2/3/4、YAFFS 與磁碟映像

### ext2 / ext3 / ext4

韌體放在**區塊裝置**而不是 raw flash 上時,rootfs 幾乎都是 ext4:eMMC 型的 NVR 與
閘道器、x86 設備、OpenWrt 的 x86 映像。`ext.py` 一個 reader 涵蓋三代:

- ext2/3 的 block map(直接、single / double / triple indirect)與 ext4 的 extent tree
  都讀;hole 與未初始化的 extent 讀成零,和裝置上一樣。
- htree 索引目錄以線性方式走訪即可完整列出(索引藏在線性走訪會跳過的 entry 裡)。
- fast / slow symlink、inline data(小檔案直接存在 inode 與 `system.data` xattr)。
- **不讀、並且明說的**:fscrypt 加密的檔案逐個記為 opaque 元件並寫明原因;journal
  **不重播** —— 標記為「需要 recovery」的檔案系統會附上警告。

驗證:OpenWrt 23.05.5 x86-64 官方映像的 rootfs 分區,**1,069 個檔案逐一與同版本的
SquashFS rootfs 比對,13.5 MB 內容零差異** —— 一個 reader 對照另一個 reader,在真實
資料上。

### YAFFS2 / YAFFS1

YAFFS 比 UBI 早,仍見於較舊與較簡單的 NAND 裝置:攝影機、DVR、機上盒。映像是 NAND
頁加上每頁的 spare area,tag 就在 spare 裡。**映像本身沒有記錄它的幾何** —— 頁大小、
spare 大小、tag 位置、位元組序、YAFFS 版本都隨 flash 與建置工具而變,所以 `yaffs.py`
逐一嘗試,採用「讀起來是一致檔案系統」的那一組,**從不假設**。

和 JFFS2 一樣是日誌:同一 chunk 寫過多次時以 sequence / serial number 取最新;移入
「unlinked」或「deleted」目錄的物件不列出;parent 指向檔案(而非目錄)的損壞項目
被捨棄 —— 穿過檔案的路徑不是路徑。

驗證:unblob 公開的 **79 個 YAFFS 樣本全部讀出**,與 unblob 的預期輸出逐一相符:
72 種 YAFFS2 幾何(頁 2–16 KiB、spare 16–512 bytes、兩種位元組序、tag 在 0 或 2)、
YAFFS1 兩種位元組序、hard / soft link、以及刻意損壞的映像。

### 壓縮過的磁碟映像與分區表

OpenWrt 的 x86 映像、很多設備的更新檔,是**整個磁碟映像再 gzip**。以前解壓出來的
126 MB 只被當成一大塊字串掃描;現在解壓後的內容會**再走訪一層**(只一層,而且只在
裡面找到結構時才採用),MBR / GPT 分區表會被讀出並標示。OpenWrt 23.05.5 x86-64 的
`.img.gz` 因此直接得到 150 個套件與 x86-64 架構。

## UEFI / PC BIOS

BIOS 是唯一一類**字串比對幾乎找不到任何東西**的韌體。一份 EDK2 release build
裡沒有任何函式庫 banner ——沒有 `OpenSSL 3.0.x`、沒有 `EDK II`、沒有一個 regex
抓得住的東西。實測一份公開的 OVMF 映像:整整 4 MB,我們資料庫裡**全部 36 個簽章
一個都沒命中**。

但它有另一樣東西:**build 系統自己寫進去的清單**。

### 模組清單就是 SBOM

| 來源 | 內容 | Confidence |
|---|---|---|
| `USER_INTERFACE` section | 模組名稱,build 當時怎麼叫它就是什麼(`DxeCore`、`PciBusDxe`、`SecureBootConfigDxe`) | 0.97 |
| 檔案 GUID | 即使名稱 section 被拿掉,GUID 仍然精確指認這個模組 | 0.90 |
| `VERSION` section | 模組**自己**的版本 | —— 見下方警告 |

同一份 OVMF 映像跑出 **123 個模組,119 個有名字**。

### 結構就是切法

```
Intel flash descriptor  → descriptor / BIOS / Management Engine / GbE / 平台資料
  BIOS region           → firmware volume(s)
    firmware volume     → firmware file(s)
      firmware file     → section(s)
        LZMA section    → 另一個 firmware volume,裡面才是絕大部分東西
```

實測數字:**1.4 MB 壓縮 → 16 MB 解開,123 個模組裡有 112 個在裡面**。不解壓縮的
工具看到十來個模組就當自己讀完了一份 BIOS。

解開的內容也會照樣跑字串比對 —— 那份 OVMF 唯一命中的元件(OpenSSL,只有符號沒有
版本)就只在解壓後的 volume 裡找得到。

### Management Engine 不會被當成韌體的一部分

客戶 dump 出來的通常是整顆 SPI flash,裡面除了 BIOS 還有 **Intel ME** —— 簽章過
的 Intel 程式碼,Intel 以外沒有人讀得懂。把整個檔案一起量,等於把兩件不同的東西
平均起來,結果哪一件都不描述。fw2sbom 依 descriptor 切開,ME 區段照實報成
**opaque、未列舉**。

同理,與模組 volume 共用檔頭的 **variable store(NVRAM)**不會被當成模組來讀 ——
它裝的是 UEFI 變數。(真實映像第一次跑就從 NVRAM 裡「生」出了一個不存在的模組,
所以這條規則是被真檔逼出來的。)

### 三個刻意的限制

- **不發 purl。** UEFI 模組不是任何生態系裡的套件,硬生一個
  `pkg:generic/DxeCore` 等於餵給 CVE 比對系統一個世上不存在的識別碼 —— 比留空更糟。
  身分用 GUID(`fw2sbom:uefi_guid`),那個是精確的。
- **`VERSION` section 不是函式庫版本。** EDK2 實務上幾乎永遠是 `1.0`,它描述的是
  模組本身。有就照報,並附一句說明它不是拿去比對 CVE 的東西。
- **EFI/Tiano 壓縮(LZMA 之前那套,部分廠商仍在用)認得但解不開。** 這類 section
  會**明確報告為讀不到**,而不是略過 —— 略過會讓清單靜靜變短,那正是這個工具最
  不該做的事。

### CPU microcode

BIOS 會帶著主機板支援的每一顆處理器的 microcode,而 Intel 的安全公告正是以
microcode 版本來寫的(「CPUID 806EC,於 microcode 0xF4 修正」)。只列出 BIOS 模組、
沒有 microcode 的 SBOM,漏掉的正是 CPU 漏洞要比對的那個元件。

- 讀的是 Intel 在 SDM 公開的 **48 bytes 檔頭**:revision、日期、CPUID、平台旗標、
  大小,以及 extended signature table(同一個更新適用的其他 CPUID)。更新本體是
  加密的,不讀、也讀不了。
- 每個更新成為一個元件,名稱依 Intel 自己的檔名慣例(`intel-microcode-06-8e-0c`),
  版本是 revision(`0xf4`)。不產生 purl —— microcode 不屬於任何套件生態系。
- **辨識很嚴格**:兩個版本欄位都要是 1、日期要是真的 BCD 日期、大小要是整 KB 且
  互相一致,而且整個更新以 32-bit 相加要等於零(處理器自己檢查的那個 checksum)。
- microcode 本來就是加密的,以熵值判斷會被當成「無法分析」的區段;以檔頭辨識後
  它是一個元件,不再產生錯誤的 opaque 紀錄。
- 用 Intel 公開 repository 的真實更新驗證(release `microcode-20260812`,含
  extended signature table)。

**AMD** 的格式不同:一個容器(magic `DMA\0`)裝著一張 equivalence table(CPUID 對應
processor revision)和一批 patch。AMD 的公告同樣以 **patch level 加 CPUID** 來寫
(「於 0x0A0011D1 修正」),而這兩項正好一個在 patch 裡、一個在 table 裡,所以兩者
都要讀才湊得齊。元件名為 `amd-microcode-19-01-01`(family-model-stepping),版本是
patch level。

AMD 的 patch 沒有 checksum,所以**只讀完整的容器** —— 散落在映像裡的單一 patch 無法
與雜訊分辨,而 linux-firmware 與帶 AMD microcode 的 BIOS 都是以容器形式存放。以
`linux-firmware` 的 family 17h / 19h 與 2008 年的舊容器驗證(共 41 個 patch)。

### 驗證狀態

firmware volume / file / section / LZMA 這條路是對著公開的 EDK2 OVMF build 開發
與驗證的。**Intel flash descriptor 那段是照公開規格寫的,還沒跑過真實廠商 dump**
—— 手上還沒有客戶的 BIOS 樣本。有樣本的話這是最該先跑的東西。

## 內嵌標準資料 (Embedded standard data)

不是所有可識別的東西都是連結進去的軟體函式庫。顯示控制器韌體內嵌大量**標準化
資料**,這些是靠解析與驗證結構本身找出來的,不是字串比對:

| 標準 | 偵測方式 | 產出 |
|---|---|---|
| VESA E-EDID | 128-byte 區塊、`00 FF FF FF FF FF FF 00` magic、checksum 必須為 0、PnP ID 需為合法大寫字母 | 區塊數、EDID 結構版本、PnP 廠商 ID、monitor name descriptor |
| VESA MCCS / DDC-CI | `prot(monitor)type(...)` capability string,版本取自 `mccs_ver(x.y)` | MCCS 版本、capability string 內容、display type |

這些以 CycloneDX `data` 型別輸出,並帶 `fw2sbom:evidence_class =
embedded-standard-data` 屬性,與 signature 命中的軟體元件明確區分——避免有人把
「內嵌 EDID 資料表」誤讀成「連結了某個 OSS 函式庫」。

範例(Realtek RTD279x monitor scaler 韌體,576 KB):

```
[fw2sbom] architecture: MCS-51 / 8051
[fw2sbom]   mcs-51: 8 LJMP interrupt vectors: RESET@0x0000->0x1b9e, INT0@0x0003->0x1c9e, ...
[fw2sbom]   mcs-51: core 8051 opcodes (LCALL/LJMP/MOV DPTR/MOVX/RET) are 18.0% of all bytes (uniform random would be 2.3%)
[fw2sbom] payload verdict: plaintext (entropy 6.830 bits/byte)
[fw2sbom] embedded standard: VESA E-EDID x10 (v1.4, vendors ACR, DEL, RTK, VSC)
[fw2sbom] embedded standard: VESA MCCS 2.2 capability string x2
[fw2sbom] 2 component(s) identified
[fw2sbom]   vesa-e-edid            version=1.4          confidence=0.95 (high) [embedded standard data]
[fw2sbom]   vesa-mccs              version=2.2          confidence=0.95 (high) [embedded standard data]
```

## Confidence 計算

`confidence = min(0.97, 最高權重命中 pattern + 0.05 × 額外命中 pattern 數)`
- `high` ≥ 0.8(通常含明確版本字串)
- `medium` ≥ 0.5(元件名稱/API symbol 命中)
- `low` < 0.5(弱特徵,僅供參考)

## 版本判定 (v1.1.0)

版本來源分兩種,SBOM 內以 `fw2sbom:version_source` 區分:

1. **exact-version-string** — binary 內有明確版本字串(如 NCS banner、`mbed TLS 3.4.0`),confidence 同元件本身,purl 帶版本。
2. **inferred** — 推論版本,confidence 固定 0.4,purl 不帶版本,evidence 註明推論依據:
   - Zephyr fork tag → NCS release 對照表(如 `v3.5.99-ncs1` → NCS `2.6.x`)
   - 命中字串內的 version-like token(無專屬 version pattern 時的 fallback)

沒有任何版本線索的元件維持 `fw2sbom:version = unknown`,**不臆測**。

有些元件是**結構上**不可能從 stripped 映像取得版本的 —— 例如 nrfx 只留下
`nrfx_spim_init` 之類的 API symbol,STM32 HAL 的版本是數值巨集而非字串。這類簽章
帶一個 `version_note` 說明「為什麼拿不到」與「去哪裡拿」,輸出成
`fw2sbom:version_unavailable_reason`:

```json
{ "name": "fw2sbom:version_unavailable_reason",
  "value": "nrfx ships as source inside the nRF5 SDK and nRF Connect SDK and emits no version banner; a compiled image contains only API symbol names (nrfx_spim_init, ...). Obtain the version from the vendor's west manifest or nrfx_glue.h." }
```

「我們找不到版本」與「這個元件從來不帶版本」是兩件不同的事,下游做 CVE 比對的人
需要分得清。測試強制每個簽章**要麼有版本擷取 pattern,要麼有 `version_note`** ——
這條規則沒辦法用一個假 regex 來矇混過去。

### 產品自己的版本

SBOM 根 component 的版本預設是 `UNKNOWN`,因為只有廠商可靠地知道它。用
`--firmware-version` 指定:

```bash
./fw2sbom.py firmware.bin --firmware-version "2.4.1"
```

不填的話,同一產品的不同 release 在下游系統裡分辨不出來。要補齊精確版本,最可靠的做法是向
供應商索取 build 產物(`build/zephyr/.config`、west manifest)後人工合併。

## 拖拉式服務 (Drag-and-drop service)

`service.py` 提供一個本機網頁介面,把 `fw2sbom.py` 的分析流程包成 HTTP service,
同樣是 stdlib only(不需要 pip 安裝任何套件),只綁定 `127.0.0.1`。

```bash
python3 service.py            # 預設監聽 http://127.0.0.1:8765/(被佔用則自動換下一個),自動開啟瀏覽器
FW2SBOM_PORT=9000 python3 service.py   # 指定 port(被佔用則報錯)
```

打開頁面後,把 firmware 檔案拖進 drop zone(或點擊選檔),頁面會顯示架構、payload
verdict、封包容器資訊與辨識出的 component 清單(name / version / confidence /
level),並提供**三個下載連結**:CycloneDX JSON、SPDX 2.3 JSON 與 Excel 證據報告,
與 CLI 的 `-d/--out-dir` 產出的內容完全相同(兩者共用同一個分析流程)。分析在記憶體
中進行,檔案內容不會寫入磁碟、也不會送到本機以外的地方。

輸入格式與 CLI 一致:raw `.bin`、`.hex`、`.s19`、`.uf2`、`.elf`、ESP32 映像與整顆
flash dump,以及廠商封包格式(自動去框)。

### 進度條

拖檔案進去之後,頁面會顯示目前在哪一步、做到哪裡:

```
拆解與掃描各區段                                          70%
██████████████████████████████░░░░░░░░░░░░░░
解析執行檔 546 / 3274                        第 5 步 / 共 7 步 · 已用 6.8 秒
```

**進度條只在伺服器回報「真的做完了某件事」時才前進,從不靠計時器推。** 一條自己
慢慢爬、然後卡在 90% 的進度條,是為了讓等待感覺短一點而說的小謊 —— 一個整個工作
就是「如實說出讀到什麼、沒讀到什麼」的工具,不應該說這種謊。它也只會往前,不會倒退。

同理,**只顯示已用時間,不顯示預估剩餘時間。** 同一個階段在 router、BIOS、攝影機
韌體上花的時間差好幾倍(實測去框階段:ESP32 佔 55%、BIOS 佔 3%),任何剩餘時間的
估計都只是穿上量測外衣的猜測。

各階段在進度條上的比例,是對 router、BIOS、ESP32 三種真實映像實測後取的平均;
**階段內**怎麼前進則一律是實際計數:

| 回報內容 | 例子 |
|---|---|
| 封包框間距搜尋 | 嘗試封包框間距 408 / 498 |
| 各區段的熵值判斷 | 判斷區段 2 / 4(重複位元組):Linux kernel (lzma) |
| 各區段的字串與簽章掃描(依位元組數加權) | 掃描區段 2 / 4:Linux kernel (lzma) |
| 檔案系統裡的執行檔 | 解析執行檔 546 / 3274 |
| 未被套件資料庫涵蓋的檔案 | 掃描檔案 1200 / 3274 |

技術上,`/analyze/start` 收下檔案後立刻回傳一個 job,頁面每 250 ms 查詢
`/progress/<id>`;上傳本身的進度由瀏覽器直接回報。原本的同步 `/analyze` 仍然保留。

### 一次拖入多個檔案或整個資料夾

可以一次選取多個檔案、拖入整個資料夾,或按「或選擇整個資料夾」。只有一個檔案時
介面與以前完全相同;多個檔案時會出現一張批次表:

- 檔案**依序**分析,每一列顯示等待中 / 分析中 / 完成 / 錯誤、元件數、無法分析的
  區段數,以及三個下載連結;按「查看」在下方顯示那個檔案的完整結果。
- **「全部下載(ZIP)」**把每個檔案的 CycloneDX、SPDX、證據報告,加上一份
  `batch-summary.csv`,打包成一個 zip。同名檔案會自動改名(`router (2)_SBOM.cdx.json`),
  不會互相覆蓋。
- 廠商 SBOM 只用於單一檔案分析:把一份供應商 SBOM 拿去和一整批不同的韌體比對
  沒有意義,批次時不會套用,頁面會說明。

### 大檔案

- **上傳一邊到達一邊解析**,韌體在記憶體裡只有一份。以前會先把整個請求讀進記憶體
  再切開,一份 500 MB 的 flash dump 在分析開始前就佔用四、五倍的記憶體;實測 100 MiB
  的上傳,尖峰由約 400 MiB 降到約 107 MiB。
- **仍然不寫入磁碟** —— 暫存檔也是客戶韌體的一份拷貝,放在一個他們沒有選擇的地方。
- **一次只跑一個分析。** 第二個上傳(另一個分頁、批次裡的下一個檔案)會排隊,
  進度條顯示「排隊等候其他分析完成」。兩份 500 MB 的映像同時展開,是筆電記憶體
  用完的典型方式。
- 分析結果保留一小時,上限改以**總位元組數**計(512 MB),不再只算筆數 —— 五十個
  小型 MCU 結果不會把批次的第一個擠掉。

### 在介面裡匯入廠商 SBOM

drop zone 下面有一個「廠商 SBOM(選用)」區域,可以拖或選 CycloneDX / SPDX JSON,
**可同時放多份**(一個產品往往有多個供應商,合併成一份就分不出哪一句是誰說的)。

這條路徑本來只有 CLI 有,而需要它的正正是最碰不到 CLI 的那批客戶:映像加密就讀不到
裡面的元件,任何靜態工具都一樣,唯一的出路是向供應商索取他們自己的 SBOM。

頁面會逐份顯示:

| 欄位 | 意思 |
|---|---|
| 獲映像佐證 | 廠商說有,映像裡也找得到 |
| **版本衝突** | 廠商聲明的版本與映像裡編進去的不同 —— 整個比對功能存在的理由,用紅色標出 |
| 未觀察到 | 廠商說有,但映像裡找不到。**這不代表不存在** |

元件表格裡,廠商聲明的項目帶「廠商聲明」標籤、confidence 欄顯示「未觀察到」——
廠商的主張與我們的觀察都是元件,但不是同一種宣稱,表格必須分得開。

讀不到的廠商檔案會單獨列出原因,不會靜靜被略過:「0 個衝突」與「我們根本打不開你
供應商那份檔案」在畫面上看起來一模一樣,除非後者講出來。

上傳的廠商 SBOM 同樣只存在於記憶體裡,不會寫入磁碟。

同一個區域也接受**連結器 map**(`.map` / `.m51`)。頁面會顯示每份 map 的核對結果:
同一個 build 則列出它指認的元件與尚未歸屬的 object 數;不是同一個 build 則明講
完全未採用。把 zip 拖進 drop zone 時,頁面會註明實際分析的是 zip 裡的哪一個檔案(或更新包裡的幾份映像),以及哪些沒有分析。

預設的 8765 若已被其他程式佔用(包括另一個已經開著的 fw2sbom),服務會**自動改用
下一個空閒的 port**(8766、8767…,都滿了就由系統指派),在視窗裡印出實際使用的
port,並讓瀏覽器直接開到那個位址。它從不與別的程式共用同一個 port —— 每個候選
port 都是獨佔綁定,被佔用的就跳過 —— 所以不會出現「服務啟動了,但瀏覽器連到的是
別的程式」。

用 `FW2SBOM_PORT=<port>` 明確指定 port 時則不會自動改:指定的 port 被佔用就直接
報錯結束(exit code 1),因為指定 port 通常是有書籤或防火牆規則在等它。

### Portable 版(唯一的交付形式)

客戶不需要自己裝 Python,我們也不交付任何自己編譯出來的執行檔:發布的是
「隨附官方 Python 直譯器的資料夾」。

> **曾經有過 PyInstaller 單檔 `.exe`,已經取消。**它沒有數位簽章,Windows
> SmartScreen / 防毒軟體會攔下或跳「未知發行者」警告,而要真的解決得買 EV
> 程式碼簽章憑證。Portable 版存在的理由正正就是繞開這件事 —— 同時維護兩種交付
> 形式,等於維護一個比替代品差的東西。歷史紀錄留在 [RELEASE.md](RELEASE.md)。

**這件事已經腳本化了**,不用手動做:

```powershell
.\scripts\build-portable.ps1
```

腳本會下載官方 embeddable CPython、比對 `scripts/python-embed.sha256` 裡釘住的
SHA-256(對不上就刪掉下載檔並中止)、把 fw2sbom 的檔案放到 `app` 資料夾裡的
`python.exe` 旁邊、
用打包好的直譯器自己跑一次 smoke test,最後輸出 `dist-portable/fw2sbom-portable.zip`
並印出要抄進 [RELEASE.md](RELEASE.md) 的 hash。

zip 是用 `scripts/make_deterministic_zip.py` 寫的(entry 排序、timestamp、壓縮
等級全部固定),所以**同一個 commit 重新打包會得到完全相同的 SHA-256** —— 客戶
手上那個檔案可以被獨立驗證,而不是只能相信我們的紀錄。

第一次在新機器上打包、或換 CPython 版本時,pin 檔裡可能還沒有對應的 hash,腳本
會警告並印出下載到的 SHA-256;去 python.org 的 release 頁對過之後,再用
`-PinHash` 記錄下來。

腳本實際做的事(手動重現時的步驟):

```bash
# 1) 下載官方 embeddable 版 Python(以 3.12.7 為例),解壓縮成一個資料夾,
#    跟 python.exe 放在同一層的 python312._pth 預設就含 "." (當前目錄),
#    不用另外修改
# 2) 把 service.py / fw2sbom.py / evidence_report.py /
#    onecra_logo.png / onecra_icon.png 複製到同一個資料夾(跟 python.exe 平行,
#    不要放進子資料夾 —— 這樣 ._pth 的 "." 才找得到它們)
# 3) 上面這個資料夾命名為 app,在它的外層放 scripts/Start-fw2sbom.bat 與
#    scripts/portable-README.txt(改名 README.txt)—— 客戶解壓後只看到這三樣
# 4) 整個資料夾壓成 zip
```

- `.bat` 裡呼叫直譯器**一定要用 `"%~dp0app\python.exe"` 這種絕對路徑**,不能寫裸的
  `python.exe`——如果客戶電腦上另外裝過 Python 並加進 PATH,裸檔名會被系統 PATH
  上的那個 Python 搶先解析到,兩邊的 `pythonXY.dll` 版本對不上,`import socket`
  就會噴 `Module use of pythonXXX.dll conflicts with this version of Python`。
  用完整路徑可以完全避開這個問題。
- 整個資料夾(python.exe + 一堆 .pyd/.dll + 我們的 4 個 .py/.png + `.bat`)大約
  20 MB,壓縮成 zip 給客戶,解壓縮後雙擊 `.bat` 就是「one click」——不會有
  SmartScreen「未知發行者」警告,因為裡面沒有我們自己編譯/連結出的 exe。
- 行為與 `python service.py` 完全一致:只綁定
  `127.0.0.1`、自動開瀏覽器、`--console` 式保留視窗可見分析過程、
  port 被佔用時會明確報錯而不是靜默失敗。
- 這個 embeddable Python 是官方從 python.org 發佈、可自由重新散布的版本,不含
  pip / tkinter,但 fw2sbom 全部依賴都是 stdlib,不受影響。

## 擴充 signature

簽章庫放在 `signatures/*.json`,依生態系分包(`mcu-rtos`、`mcu-lib`、
`vendor-nordic`、`vendor-st`、`linux`),與分析程式碼分離 —— 更新簽章不用動
`fw2sbom.py`,客戶也可以自己加。每個包長這樣:

```json
{
  "pack": "linux",
  "description": "Userland and kernel components of Linux-based firmware",
  "signatures": [
    {
      "name": "busybox",
      "supplier": "BusyBox",
      "type": "application",
      "purl": "pkg:generic/busybox",
      "description": "BusyBox multi-call userspace utilities",
      "patterns": [
        { "regex": "BusyBox v([0-9]+\\.[0-9]+\\.[0-9]+)", "weight": 0.95, "vgroup": 1 },
        { "regex": "BusyBox is a multi-call binary", "weight": 0.8 }
      ]
    }
  ]
}
```

- `weight` 介於 0 到 1;`vgroup` 是版本號的 capture group 編號(選填,但**沒有
  版本號的元件無法對應 CVE**,新增簽章時盡量補一個帶 `vgroup` 的 pattern)
- `purl` 存不帶版本的基底,版本在命中時才接上去
- 載入時會驗證:regex 能不能編譯、`weight` 範圍、`vgroup` 是否超出 group 數、
  `type` 是不是合法的 CycloneDX 型別。有問題會直接報錯,不會默默略過

加自己的包而不動到內建的:

```bash
./fw2sbom.py firmware.bin --signatures /path/to/my-packs/
FW2SBOM_SIGNATURES=/path/to/my-packs ./fw2sbom.py firmware.bin
```

同名簽章由後載入的包覆蓋(這就是客製化內建簽章的方法);同一個目錄裡重複定義
同一個名字則是錯誤。**完全找不到任何簽章包時工具會直接報錯結束**,而不是產生
一份空的 SBOM —— 「資料庫沒送到」不可以長得像「這份韌體沒有元件」。

## 測試

```bash
python -m unittest discover -s tests -v
```

測試用的韌體映像是跑的時候即時合成的(`tests/make_fixtures.py`,固定 seed,
每次產出 byte-identical),不進倉庫。

另外有一組 **corpus 測試**,跑在真實的廠商韌體上(GL.iNet GL-MT300N-V2,
OpenWrt 22.03.4,MIPS)。合成 fixture 只能證明解析器符合規格書;真實映像才能
證明它扛得住廠商實際出貨的東西 —— 而那正是韌體解析通常出事的地方。映像不進
倉庫,用以下指令取得,沒有它時這組測試會 skip:

```bash
python scripts/fetch-corpus.py
```
涵蓋:架構判定、去框(含框架在後的已知
限制)、opacity 判定、簽章比對與版本擷取、EDID/MCCS 結構解析、SBOM 結構與
bom-ref 一致性、Excel 報告、service 的記憶體存放區。

另外有一組**針對已知缺口**的測試(`KnownGapTest`):它們斷言的是「今天做不到」
的行為,例如壓縮過的 Linux router 映像目前找不到任何元件。這些測試**應該在對應
的 roadmap 項目完成時失敗** —— 那次失敗就是功能完成的訊號,不是 regression。

要把輸出對官方 CycloneDX 1.6 schema 驗證(CI 會做):

```bash
pip install jsonschema
python tests/fetch_schema.py
python -m unittest discover -s tests
```

schema 沒抓下來或沒裝 `jsonschema` 時,該項測試會 skip 而不是假裝通過。

## 限制

- 萃取 ASCII 與 UTF-16LE 字串;不做反組譯、不做 code-similarity(FLIRT/BinDiff
  類)比對
- 容器走訪認得 U-Boot legacy uImage、FIT、UBI 與 TRX / CHK / SHRS / BNEG / FRM;
  TP-Link / HiSilicon 等其餘廠商自訂檔頭尚未支援
- FIT 的簽章只記錄存在,不驗證;OpenWrt metadata 的 CRC 不驗證
- 檔案系統支援 SquashFS 4.0 / 3.x、CramFS、JFFS2、UBI / UBIFS、initramfs、ext2/3/4、
  YAFFS;SquashFS 1.x / 2.x、ROMFS、FAT、F2FS 尚未支援
- UBIFS 與 ext3/4 都不重播 journal:從運行中裝置讀出的 dump,最後一次 commit 之後的
  變更看不到
- ext4 的 fscrypt 加密檔案讀不到,會逐個記為 opaque 元件
- 指令集判定僅涵蓋 ARM Cortex-M 與 MCS-51;其他架構(RISC-V、Xtensa、8051 以外
  的 8-bit 核心)會回報「未識別」,分析仍會繼續但少了架構這條證據
- 8051 韌體通常由 Keil C51 等專有工具鏈編譯、內容多為廠商自有程式碼,不一定含
  可識別的第三方元件;此時「僅偵測到內嵌標準資料」是正確結果,不是分析失敗
- 版本字串可被移除或竄改;加密/壓縮映像需先解開(工具會判定並標記為 opaque,
  但不會嘗試破解廠商加密)
- 框架在**後**的封包格式(`[payload][checksum][length][page][seq]`)去框後會少掉
  第一個 payload chunk:第一組框架之前的那段資料無法與檔頭區分
- 交付格式:raw `.bin`、ELF、Intel HEX、Motorola S-record、UF2 都直接讀取;
  稀疏格式的空隙以 `0xFF`(抹除 flash)填補,填充量與重組基底位址寫入 SBOM

## 授權

**專有軟體,保留一切權利。**詳見 [LICENSE](LICENSE)。

這個倉庫公開,只是因為 GitHub Pages 需要公開倉庫才能提供下載頁 —— 不代表開源。

不過授權明確允許兩件事:

- **fw2sbom 產生的 SBOM 與證據報告屬於你**,可自由使用、發佈、交給監管方或客戶。
- **原始碼可以閱讀,用於評估、安全審查與稽核。**一個產出供應鏈文件的工具,應該
  容許依賴那些文件的人檢查它。

隨套件散布的第三方元件見 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
簡短版:runtime 依賴為零;portable 套件內含 python.org 官方發佈、未經修改的
CPython 3.12.7(PSF 授權,授權檔原樣保留在套件中)。

## 專案結構

```
fw2sbom/
├── fw2sbom.py              # 主程式(CLI)
├── evidence_report.py      # Excel 證據報告產生器(stdlib-only xlsx writer)
├── spdx_report.py          # SPDX 2.3 JSON 輸出(由 CycloneDX 文件轉換)
├── container.py            # 容器走訪、解壓、套件資料庫解析
├── squashfs.py             # 唯讀 SquashFS 4.0 / 3.x reader(stdlib only)
├── elf.py                  # 精簡 ELF reader(DT_NEEDED / SONAME / .comment)
├── esp32.py                # Espressif image、app descriptor、partition table
├── uefi.py                 # UEFI flash descriptor、firmware volume、模組清單
├── cramfs.py               # 唯讀 CramFS reader(兩種位元組序)
├── jffs2.py                # 唯讀 JFFS2 reader(節點重組、unlink、CRC 驗證)
├── lzo.py                  # 純 Python LZO1X 解壓
├── ubi.py                  # UBI volume 重組(erase block、volume table、sqnum)
├── ubifs.py                # 唯讀 UBIFS reader(走 index、CRC 驗證)
├── fit.py                  # U-Boot FIT(device tree 解析、hash 驗證)
├── cpio.py                 # initramfs(newc cpio,多 archive、hard link)
├── ext.py                  # 唯讀 ext2/3/4 reader(block map、extent、inline data)
├── yaffs.py                # YAFFS2 / YAFFS1 reader(幾何逐一嘗試判斷)
├── microcode.py            # Intel CPU microcode 檔頭(CPUID、revision、checksum)
├── vendor_container.py     # TRX / CHK / SHRS / BNEG / FRM、Android boot、Trident 檔頭
├── sparse.py               # Android sparse image(不展開的分割區視圖)
├── image_input.py          # ELF / Intel HEX / S-record / UF2 讀入成平坦映像
├── vendor_sbom.py          # 讀入廠商 SBOM 並與分析結果對帳
├── build_map.py            # 連結器 map(GNU ld / Keil BL51):build 核對、元件辨認
├── archive_input.py        # 從交付的 zip 裡挑出韌體,或認出整個更新包
├── service.py              # 拖拉式本機網頁服務(localhost drag-and-drop UI)
├── onecra_logo.png         # 頁首品牌 logo(service.py 內嵌用)
├── onecra_icon.png         # 瀏覽器分頁 favicon(service.py 內嵌用)
├── signatures/             # 簽章庫(依生態系分包的 JSON)
│   ├── mcu-rtos.json
│   ├── mcu-lib.json
│   ├── vendor-nordic.json
│   ├── vendor-st.json
│   └── linux.json
├── tests/
│   ├── make_fixtures.py          # 合成測試韌體產生器(固定 seed,可重現)
│   ├── test_fw2sbom.py           # regression 測試(stdlib unittest)
│   ├── test_build_inputs.py      # 連結器 map、zip 輸入、MIPS BE、舊版 SquashFS
│   ├── test_display_firmware.py  # SquashFS 3.x、多個壓縮流、Keil C51
│   ├── test_update_packages.py   # 更新包、sparse image、16-bit x86、多版本
│   └── fetch_schema.py           # 抓官方 CycloneDX schema 供驗證用
├── scripts/
│   ├── build-portable.ps1        # 打包免簽章 portable 版(驗 hash + smoke test)
│   ├── make_deterministic_zip.py # 可重現的 zip writer(固定排序/timestamp)
│   ├── Start-fw2sbom.bat         # portable 版的啟動器(會被複製進包裡)
│   ├── portable-README.txt       # 包裡的 README.txt
│   ├── fetch-corpus.py           # 下載 corpus 測試用的真實廠商韌體
│   └── python-embed.sha256       # 釘住的官方 CPython embeddable hash
├── .github/workflows/ci.yml      # Linux + Windows 測試、schema 驗證、可重現打包
├── pyproject.toml
├── RELEASE.md              # 每個交付 build 的 hash / commit / CPython 版本紀錄
├── STATUS.md               # 單頁專案狀態快照
├── LICENSE                 # 專有授權
├── THIRD-PARTY-NOTICES.md  # 我們散布了什麼不是自己寫的
├── docs/                   # 下載頁(GitHub Pages 來源)
├── README.md
└── requirements.txt
```
