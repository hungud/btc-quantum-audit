# btc-quantum-audit

**[English](README.md) | [Tiếng Việt](README.vi.md)**

Công cụ dòng lệnh (CLI), Web UI chạy tại máy (local) và thư viện TypeScript gọn nhẹ giúp kiểm tra mức độ sẵn sàng hậu lượng tử (Quantum Readiness) cho địa chỉ, ví HD (`xpub`/`ypub`/`zpub`) và giao dịch Bitcoin — phát hiện các bề mặt lộ Public Key trên `secp256k1` trước thuật toán Shor.

**Tuyệt đối không chạm vào khóa bí mật:** `btc-quantum-audit` chỉ phân tích dữ liệu công khai on-chain. Công cụ chủ động từ chối ngay lập tức nếu người dùng nhập nhầm khóa bí mật mở rộng (`xprv`/`yprv`/`zprv`).

![Báo cáo QA trên Mainnet](docs/qa_live_audit_report.png)

## Tại sao Quantum Readiness quan trọng với Bitcoin?

Máy tính lượng tử đủ mạnh (CRQC) chạy **thuật toán Shor** có thể suy ngược ra Private Key từ Public Key trên đường cong `secp256k1` (ECDSA và Schnorr) nếu Public Key đã bị lộ công khai trên blockchain:

| Loại Script | Tình trạng lộ Public Key | Mức rủi ro (khi còn số dư) | Ghi chú |
|---|---|---|---|
| `P2PK` | Lộ vĩnh viễn ngay trong `scriptPubKey` | `CRITICAL` | Output kiểu cổ điển thời kỳ đầu (quét qua `--tx`) |
| `P2MS` | Lộ vĩnh viễn ngay trong `scriptPubKey` | `CRITICAL` | Bare multisig |
| `P2TR` | Lộ trực tiếp 32-byte tweaked public key | `HIGH` | Taproot chuẩn BIP-341 hỗ trợ chi tiêu key-path; theo dõi BIP-360 (`P2MR`) |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` *(tái sử dụng)* | Đã lộ on-chain trong `scriptSig` / `witness` từ lần chi tiêu trước | `CRITICAL` | Địa chỉ có `spent_txo_count > 0` và vẫn còn số dư |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` *(chưa tiêu)* | Được bảo vệ sau lớp băm `HASH160` / `SHA256` | `LOW` | Tạm an toàn cho tới khi chi tiêu (không tái sử dụng địa chỉ sau khi tiêu) |

## Cài đặt & Sử dụng nhanh

Yêu cầu Node.js `>= 20`.

```bash
npm install
npm run build
```

### 0. Mở giao diện Web UI tại máy (`v0.3.0`)

Khởi chạy bảng điều khiển kiểm tra trực quan tại `http://127.0.0.1:8787` (không cần web server ngoài):

```bash
node dist/src/cli.js serve --port 8787
```

### 1. Kiểm tra danh sách địa chỉ công khai

```bash
node dist/src/cli.js --address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa,bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297 --format md
```

### 2. Quét toàn bộ ví HD (`xpub` / `ypub` / `zpub`) tại máy

Tự động suy diễn cả nhánh nhận (`0/*`) và nhánh tiền thối (`1/*`) bằng `@scure/bip32` + `@scure/btc-signer`, dừng khi gặp `--gap-limit` địa chỉ trống liên tiếp (mặc định `20`):

```bash
node dist/src/cli.js --xpub zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs --gap-limit 20 --format html --out report.html
```

### 3. Kiểm tra Output Descriptors & Taproot NUMS (`v0.4.0`)

Hỗ trợ `pkh()`, `wpkh()`, `sh(wpkh())`, `wsh(multi|sortedmulti())`, và `tr()` (tự động nhận diện NUMS internal key chuẩn BIP-341 để phân biệt `P2TR` chỉ dùng script-path với `P2TR` lộ key-path):

```bash
node dist/src/cli.js --descriptor "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,pk(xpub.../0/*))" --gap-limit 20
```

### 4. Quét output giao dịch thô (`P2PK` / `P2MS`)

```bash
node dist/src/cli.js --tx 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b --format md
```

### 4. Các định dạng báo cáo

- `--format md` — Bảng Markdown + khuyến nghị hành động (mặc định)
- `--format json` — Dữ liệu JSON chuẩn cho tích hợp tự động
- `--format html` — Báo cáo HTML dark-theme tự chứa trong 1 file

## Quyền riêng tư & Hỗ trợ Node cá nhân (Self-Hosted)

Khi truy vấn nhiều địa chỉ qua API công cộng (Esplora / Mempool.space), máy chủ bên thứ 3 có thể liên kết các địa chỉ thuộc cùng một ví. Vì vậy, `btc-quantum-audit` luôn hiển thị cảnh báo quyền riêng tư khi dùng endpoint công cộng.

Để bảo mật tuyệt đối, hãy trỏ `--api-url` về node Esplora/Mempool tự vận hành của bạn:

```bash
node dist/src/cli.js --xpub zpub... --api-url http://127.0.0.1:3000/api
```

## Kiểm thử Offline

Toàn bộ 15 unit tests chạy 100% offline bằng dữ liệu giả lập (mocked Esplora fixtures) và vector chuẩn BIP-32/BIP-84:

```bash
npm test
```

![Kết quả Unit Test Red sang Green](docs/qa_tests_red_green.png)

## Lộ trình phát triển

- **v0.4.0 (Đã xong):** Hỗ trợ Output Descriptors (`pkh`, `wpkh`, `sh(wpkh)`, `wsh(multi|sortedmulti)`, `tr`) + tự động phát hiện BIP-341 NUMS internal key cho Taproot script-path-only.
- **v0.3.0 (Đã xong):** Giao diện Web UI tương tác tại máy (`serve`), bố cục dashboard rộng linh hoạt, link xác minh trực tiếp sang `mempool.space`, xuất báo cáo JSON/Markdown/HTML.
- **v0.2.0 (Đã xong):** Bộ phân loại địa chỉ & `scriptPubKey`, quét output giao dịch (`--tx`), quét ví HD (`xpub`/`ypub`/`zpub`) tại máy với gap limit, hỗ trợ `--api-url`, CI test offline (15/15 pass).
- **Tiếp theo:** Hỗ trợ Output Descriptors (`wpkh(...)`, `tr(...)`, `wsh(multi(...))`), kết nối trực tiếp Electrum / Bitcoin Core RPC, và checklist di chuyển theo BIP-360 (`P2MR`).

## Giấy phép

MIT
