# SecureNote-ECC

SecureNote-ECC là ứng dụng web giáo dục đáp ứng đề bài: **“Xây dựng app mã hóa, giải mã và ký trên đường cong Elliptic với p gồm 512 bit.”**

Project áp dụng Elliptic Curve Cryptography (ECC) vào một use case thực tế: ghi chú bảo mật. Người dùng đăng nhập local demo, sinh khóa, tạo ghi chú, mã hóa nội dung trước khi lưu, ký số gói ghi chú đã mã hóa, xác minh chữ ký, giải mã theo đúng người nhận và kiểm tra tamper detection.

Curve chính là **BrainpoolP512r1** với `p` dài **512 bit**. Curve **Teaching-17** chỉ dùng trong Nhật ký tính toán để minh họa công thức vì log ngắn và dễ đọc.

## Điểm Chính

- Core ECC math tự cài đặt: modular inverse, cộng điểm, nhân đôi điểm, scalar multiplication double-and-add, kiểm tra điểm và điểm vô cực.
- Không dùng thư viện ECC cấp cao cho core ECC.
- Mã hóa nội dung note bằng **ECDH + HKDF-SHA512 + AES-256-GCM**.
- Ký số bằng **ECDSA-SHA512**.
- User, workspace, note và trạng thái app được lưu bằng JSON để dễ chỉnh khi demo.
- Không lưu plaintext content của note. Trong bản demo, `title` được lưu plaintext để dễ chọn ghi chú.

## JSON Storage

Khi chạy app, thư mục `data/` được tự tạo nếu chưa có:

```text
data/
├── users.json
├── workspaces.json
├── notes.json
└── app_state.json
```

### users.json

`users.json` cấu hình người dùng local demo. Muốn đổi “Alice” thành “Huy” hoặc “Bob” thành “Người nhận”, chỉ cần sửa trường `display_name`, không cần sửa code.

Ví dụ:

```json
[
  {
    "user_id": "alice",
    "display_name": "Alice",
    "description": "Người tạo ghi chú / tác giả",
    "password": "alice123",
    "private_key_hex": "",
    "public_key_x": "",
    "public_key_y": "",
    "fingerprint": "",
    "created_at": ""
  }
]
```

Nếu `private_key_hex` trống, app cho phép sinh khóa mới và lưu lại:

- `private_key_hex`
- `public_key_x`
- `public_key_y`
- `fingerprint`

Password đang lưu plaintext để đơn giản cho demo local. Đây không phải authentication production.

### workspaces.json

Workspace gom ghi chú theo ngữ cảnh demo. Mỗi workspace mặc định dùng BrainpoolP512r1:

```json
[
  {
    "workspace_id": "crypto_class",
    "name": "Ghi chú môn mật mã",
    "description": "Workspace demo cho môn Mật mã và An toàn thông tin",
    "curve_name": "brainpoolP512r1",
    "p_bit_length": 512,
    "created_by": "alice",
    "created_at": "",
    "curve_snapshot": {
      "p": "...",
      "a": "...",
      "b": "...",
      "gx": "...",
      "gy": "...",
      "n": "...",
      "h": 1
    }
  }
]
```

Người dùng không cần nhập thủ công `p`, `a`, `b`, `Gx`, `Gy`, `n`.

### notes.json

`notes.json` chỉ lưu payload đã mã hóa, chữ ký và metadata:

```json
[
  {
    "note_id": "note_001",
    "workspace_id": "crypto_class",
    "title": "Ghi chú môn mật mã",
    "author_user_id": "alice",
    "recipient_user_id": "bob",
    "payload": {
      "algorithm": "ECIES-ECDH-HKDF-SHA512-AES-256-GCM",
      "curve_name": "brainpoolP512r1",
      "rx": "",
      "ry": "",
      "salt": "",
      "nonce": "",
      "aad": "",
      "ciphertext": "",
      "tag": "",
      "timestamp": 0,
      "recipient_fingerprint": ""
    },
    "signature": {
      "algorithm": "ECDSA-SHA512",
      "r": "",
      "s": "",
      "author_fingerprint": ""
    },
    "created_at": "",
    "updated_at": ""
  }
]
```

`content` plaintext không được lưu trong file này.

### app_state.json

Lưu trạng thái local:

```json
{
  "current_workspace_id": "crypto_class",
  "theme": "light"
}
```

## Sinh p 512-bit va Custom Curve giao duc

App co them trang **Sinh p & Curve custom** de minh hoa viec tu sinh tham so truong huu han `Fp`:

1. Sinh ung vien ngau nhien 512-bit bang `secrets.randbits`.
2. Ep bit cao nhat bang 1 de dam bao `bit_length == 512`.
3. Ep so le.
4. Kiem tra probable prime bang Miller-Rabin nhieu rounds.
5. Luu ket qua vao `data/generated_primes.json`.
6. Tu mot `p` da luu, sinh `a`, `b` sao cho discriminant `4a^3 + 27b^2 != 0 mod p`.
7. Tim diem `G` tren curve bang Legendre symbol va Tonelli-Shanks.
8. Luu curve giao duc vao `data/custom_curves.json`.

Miller-Rabin trong project la kiem tra xac suat:

```text
n - 1 = 2^s * d, voi d le
x = pow(a, d, n)
x = pow(x, 2, n) trong cac vong lap witness
```

App dung `pow(base, exponent, modulus)` cua Python de tinh luy thua modulo, khong tinh `a^d` roi moi lay modulo. Mac dinh UI dung 40 rounds cho prime 512-bit va cho phep cau hinh rounds.

Khi luu prime, `generated_primes.json` ghi metadata:

```json
{
  "prime_id": "p512_001",
  "bits": 512,
  "p": "0x...",
  "test": "Miller-Rabin",
  "source": "prime_generation",
  "rounds": 40,
  "candidate_count": 123,
  "generation_time_ms": 456,
  "created_at": "..."
}
```

Trang nay cung co chuc nang **Thu sinh so nguyen to lon nhat**. Nguoi dung chon `start_bits`, `max_bits`, `step_bits`, `rounds` va `time_limit_seconds`; app thu sinh prime voi bit length tang dan va luu lai prime co bit length lon nhat sinh thanh cong trong gioi han do. Day khong phai "so nguyen to lon nhat" theo nghia toan hoc tuyet doi, ma la prime lon nhat app sinh duoc trong gioi han thoi gian/tai nguyen da chon.

Backend chinh cho chuc nang nay la `generate_largest_prime_with_time_limit(...)`. Ham dung `time.monotonic()` va `generate_prime_with_deadline(...)` de ton trong deadline. Ket qua moi lan chay duoc luu vao `data/prime_generation_runs.json`; tung prime sinh thanh cong duoc luu vao `data/generated_primes.json`.

Schema rut gon cua `generated_primes.json`:

```json
{
  "prime_id": "p2048_20260604_153055_04",
  "source": "largest_prime_attempt",
  "run_id": "prime_run_20260604_153000",
  "bits": 2048,
  "bit_length": 2048,
  "p": "0x...",
  "test": "Miller-Rabin",
  "rounds": 40,
  "candidate_count": 220,
  "generation_time_ms": 940,
  "created_at": "2026-06-04T15:30:55"
}
```

Schema rut gon cua `prime_generation_runs.json`:

```json
{
  "run_id": "prime_run_20260604_153000",
  "started_at": "2026-06-04T15:30:00",
  "finished_at": "2026-06-04T15:31:00",
  "start_bits": 512,
  "max_bits": 8192,
  "step_bits": 512,
  "rounds": 40,
  "time_limit_seconds": 60,
  "total_time_ms": 60012,
  "best_prime_id": "p2048_20260604_153055_04",
  "best_bits": 2048,
  "attempted_bits": [512, 1024, 1536, 2048, 2560],
  "success_prime_ids": ["p512_...", "p1024_...", "p1536_...", "p2048_..."],
  "failures": [{"bits": 2560, "reason": "time_limit_reached"}],
  "stopped_reason": "time_limit_reached"
}
```

Demo de bao cao: vao **Sinh p & Curve custom**, chon `time_limit_seconds` 30 hoac 60 giay, bam **Thu sinh so nguyen to lon nhat**, sau do bam **Luu ket qua lan chay**. Bang lich su se hien `run_id`, `best_bits`, `total_time_ms` va ly do dung.

Hai file JSON bo sung:

```text
data/generated_primes.json
data/custom_curves.json
data/prime_generation_runs.json
```

Custom curve tu sinh chi phuc vu hoc tap va thuyet trinh neu chua co bac nhom `n/order`. App khong dung custom curve chua co `n` cho workflow chinh nhu ECDH, ECIES, ECDSA, tao note va giai ma note. Muon dung mot curve custom cho bao mat thuc su can tinh order bang cac cong cu/ky thuat point counting nhu SEA/SageMath va kiem tra diem sinh co order lon.

### Dung prime tu sinh de ma hoa ECC demo

Tu mot prime da luu trong `data/generated_primes.json`, app co the tao custom curve:

```text
E: y^2 = x^3 + ax + b mod p
```

App tu chon `a`, `b`, kiem tra:

```text
4a^3 + 27b^2 != 0 mod p
```

Sau do app tim diem `G` tren curve bang Legendre symbol va Tonelli-Shanks. Curve duoc luu vao `data/custom_curves.json` voi cac co:

```json
{
  "has_order": false,
  "usable_for_ecdh_demo": true,
  "usable_for_ecdsa": false,
  "usable_for_secure_workflow": false,
  "purpose": "educational_ecies_demo"
}
```

Tren custom curve nay, app co section demo ECIES/ECDH:

```text
R = kG
S_sender = kQ_recipient
S_recipient = d_recipient R
HKDF-SHA512(S.x || S.y)
AES-256-GCM encrypt/decrypt
```

Payload demo gom `curve_id`, `source_prime_id`, `R.x`, `R.y`, `salt`, `nonce`, `aad`, `ciphertext`, `tag` va warning. Moi lan encrypt/decrypt demo duoc luu vao `data/custom_curve_crypto_runs.json`.

Luu y quan trong: sinh duoc `p` chi la mot buoc. Mot bo tham so ECC an toan day du can biet order `n` cua diem sinh va subgroup lon. Vi vay custom curve chua co `n` chi la **educational ECIES/ECDH demo using generated prime p**, khong dung cho ECDSA va khong thay BrainpoolP512r1 trong secure workflow chinh. Muon danh dau `usable_for_secure_workflow=true`, can tinh order bang cong cu nhu SageMath/SEA va cap nhat `n`, `h`, `order_method`.

Workflow bao mat chinh cua SecureNote-ECC van mac dinh dung **BrainpoolP512r1** voi `p` 512-bit.

## Login Local Demo

Tab **Đăng nhập / Tài khoản** đọc danh sách user từ `users.json`.

Luồng:

1. Chọn user.
2. Nhập password demo.
3. Nếu đúng, app lưu trạng thái đăng nhập trong `st.session_state`.
4. Có nút Đăng xuất ở sidebar; khi đăng xuất, `current_user_id` trong `st.session_state` được đặt về `None`.

Login chỉ dùng để phân vai người dùng trong demo: ai là tác giả, ai là người nhận. Không dùng cho bảo mật production.

## ECC Theory

Đường cong:

```text
y^2 = x^3 + ax + b mod p
```

Private key:

```text
d in [1, n-1]
```

Public key:

```text
Q = dG
```

Độ an toàn dựa trên bài toán ECDLP: biết `G` và `Q`, việc tìm lại `d` là khó với curve đủ lớn.

Private key dạng hex là khóa bí mật `d` biểu diễn ở hệ 16. Trong luồng demo cơ bản, người dùng không cần nhập thủ công private key; app sinh khóa trong tab **Người dùng & Khóa**. Private key hiển thị trong expander chỉ để phục vụ demo môn học.

## ECIES-Style Encryption

ECC không trực tiếp mã hóa plaintext dài. SecureNote-ECC dùng hybrid encryption:

1. Sinh ephemeral key `k`.
2. Tính `R = kG`.
3. Tính shared secret `S = kQ_recipient`.
4. Dùng `S.x || S.y` làm input cho HKDF-SHA512.
5. Sinh AES key 32 byte.
6. Mã hóa bằng AES-256-GCM với nonce 12 byte.
7. AAD ràng buộc app version, algorithm, curve, recipient fingerprint, timestamp, `R.x`, `R.y`.

Khi giải mã:

1. Kiểm tra `R` nằm trên curve.
2. Người nhận tính `S = d_recipient R`.
3. Dẫn xuất lại AES key bằng HKDF-SHA512.
4. AES-GCM xác thực tag trước khi trả plaintext.

Nếu ciphertext/tag/AAD bị sửa hoặc dùng sai private key:

```text
Phát hiện dữ liệu đã bị chỉnh sửa hoặc dùng sai khóa giải mã.
```

## ECDSA

Ký:

```text
z = SHA-512(message) mod n
R = kG
r = R.x mod n
s = k^-1 * (z + d*r) mod n
```

Xác minh:

```text
w = s^-1 mod n
u1 = z*w mod n
u2 = r*w mod n
X = u1G + u2Q
valid iff X.x mod n == r
```

Message được ký là canonical encrypted note package:

```text
SecureNote-ECC-v1|title|ciphertext|timestamp|author_fingerprint
```

## Workflow App

1. Đăng nhập local demo.
2. Tạo hoặc chọn workspace.
3. Sinh khóa cho tài khoản hiện tại trong tab Sinh khóa.
4. Tạo ghi chú:
   - author = current user
   - ghi chú cá nhân mã hóa cho chính author
   - ghi chú chia sẻ chọn recipient từ `users.json`
   - content được mã hóa bằng public key của người có quyền đọc
   - package đã mã hóa được ký bằng private key của author
5. Người nhận mở Hộp thư / Giải mã.
6. App lấy public key của author để verify ECDSA.
7. Nếu current user nằm trong access list của ghi chú, app dùng private key của current user để decrypt.
8. Demo chỉnh sửa tạo bản tampered trong memory để chứng minh verify/decrypt fail.
9. Trang Mô phỏng ECDH chỉ phục vụ học tập: sinh ephemeral key `k`, tính `R = kG`, `S_sender = kQ_recipient`, `S_recipient = d_recipientR` và so sánh shared secret. Trang này không tạo note thật và không ghi vào `notes.json`.

Chức năng chia sẻ note thật nằm trong tab **Tạo ghi chú** bằng lựa chọn **Ghi chú chia sẻ**. Trang **Mô phỏng ECDH** chỉ dùng để thuyết trình cơ sở toán học giúp người gửi và người nhận tạo cùng khóa AES mà không truyền private key.

## Navigation

- Tổng quan
- Đăng nhập / Tài khoản
- Không gian ghi chú
- Sinh khóa
- Tạo ghi chú
- Hộp thư / Giải mã
- Mô phỏng ECDH
- Demo chỉnh sửa
- Nhật ký tính toán

## Chạy Ứng Dụng

```bash
cd securenote_ecc
pip install -r requirements.txt
streamlit run app.py
```

Backend FastAPI tùy chọn:

```bash
cd securenote_ecc
uvicorn api:app --reload
```

## Chạy Test

```bash
cd securenote_ecc
pytest
```

## Giới Hạn

- Đây là project giáo dục, không thay thế thư viện mật mã production.
- ECC math tự cài đặt chưa đảm bảo chống side-channel.
- AES-GCM dùng từ `cryptography` cho symmetric encryption; ECC core vẫn tự cài đặt thủ công.
- Login local demo không phải authentication production.
- Password demo và private key demo có thể lưu plaintext trong JSON để dễ trình bày. Không dùng cách này cho hệ thống thật.

## Dùng p tự sinh để mã hóa ECC demo

Ngoài curve chính BrainpoolP512r1, app có phần **Sinh p & Curve custom** để minh họa việc dùng một số nguyên tố `p` đã sinh trong `data/generated_primes.json` để tạo một đường cong elliptic giáo dục trên trường `Fp`:

```text
E: y^2 = x^3 + ax + b mod p
```

Luồng xử lý:

1. Người dùng sinh hoặc chọn một prime `p` đã lưu.
2. App sinh ngẫu nhiên `a, b` và kiểm tra discriminant:

```text
4a^3 + 27b^2 != 0 mod p
```

3. App tìm điểm `G` nằm trên curve bằng Legendre symbol và Tonelli-Shanks.
4. App lưu curve custom vào `data/custom_curves.json`.
5. Người dùng chọn curve custom và chạy demo ECIES/ECDH:

```text
R = kG
S_sender = kQ_recipient
S_recipient = d_recipientR
HKDF-SHA512
AES-256-GCM
```

Payload demo gồm `curve_id`, `source_prime_id`, `R.x`, `R.y`, `salt`, `nonce`, `aad`, `ciphertext`, `tag` và cảnh báo giáo dục. Mỗi lần mã hóa/giải mã demo được lưu vào `data/custom_curve_crypto_runs.json`.

Lưu ý quan trọng: nếu chưa biết bậc nhóm `n`, curve custom này chỉ dùng để minh họa ECIES/ECDH. Không dùng curve thiếu `n` cho ECDSA hoặc luồng ghi chú chính. Muốn thay BrainpoolP512r1 hoàn toàn cần tính order `n` bằng công cụ như SageMath/SEA và kiểm tra điều kiện an toàn của điểm sinh.
