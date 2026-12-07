# TryHackMe Writeup — Cypher Creek: Box Office

**Kategori:** File Forensics
**Difficulty:** Medium
**Points:** 30
**Flag Format:** `ABC-DEFGH` (tiga huruf, hyphen, lima huruf)

---

## 📖 Ringkasan Cerita

Setelah ransom portal berhasil dibobol di tantangan sebelumnya, Bandit Yeti membalas dengan mengirimkan video pesan yang disiarkan lewat TV diner. Pesannya berupa puisi yang mengisyaratkan bahwa video itu sendiri **menyembunyikan sesuatu**. Tidak ada mesin target di tantangan ini — hanya satu file video yang perlu dianalisis secara forensik untuk menemukan flag.

---

## 🔍 1. Analisis Awal File

### Download & Identifikasi File

```bash
file challenge-1794812965658.mp4
# challenge-1794812965658.mp4: ISO Media, MP4 Base Media v1 [ISO 14496-12:2003]
```

### Cek Metadata

```bash
exiftool challenge-1794812965658.mp4
```

Hasil penting dari exiftool:

| Field | Nilai |
|---|---|
| File Size | 9.9 MB |
| Duration | 0:00:46 |
| Media Data Offset | 36465 |
| Media Data Size | 9809430 |
| Image Size | 1920x1080 |
| Video Codec | H.264 |
| Audio Codec | AAC, 48kHz, stereo |

Tidak ditemukan field metadata mencurigakan (comment, keyword, dll) yang menyimpan teks tersembunyi secara langsung.

### Menonton Video

Sesuai instruksi room ("Press play first"), video ditonton langsung. Isinya: sebuah gambar statis wajah Yeti bergaya kartun (tidak ada animasi/perubahan visual), dengan **narasi suara** yang membacakan ulang puisi yang sama persis dengan deskripsi room:

> *"One careless click, and down you are failed... the key that you crave, I have hidden it hard... this humble little message is hiding a part..."*

Karena narasinya hanya pengulangan teks yang sudah diketahui, dan visualnya statis, jalur eksplorasi dialihkan ke:
1. Scene detection (cek perubahan visual tersembunyi) — **hasil nihil**, tidak ada scene change terdeteksi.
2. OCR di seluruh frame video — **hasil nihil**, tidak ada teks ter-render di gambar.
3. LSB steganography pada file audio (`.wav`) — **hasil nihil**, hanya noise biner tanpa pola bermakna.
4. Spectrogram audio — **hasil nihil**, hanya pola suara normal tanpa gambar/teks tersembunyi di domain frekuensi.

---

## 🧩 2. Menemukan Data Tersembunyi (Appended Data)

### Kalkulasi Offset

Membandingkan data dari `exiftool` dan `ffprobe`:

```bash
ffprobe -v quiet -print_format json -show_format -show_streams challenge-1794812965658.mp4
```

- `Media Data Offset` (exiftool): `36465`
- `Media Data Size` (exiftool): `9809430`
- Total data resmi: `36465 + 9809430 = 9845895`
- Ukuran file sebenarnya (`ffprobe` → `format.size`): `9853382`

**Selisih: `9853382 - 9845895 = 7487 byte`**

Ini menandakan ada **7487 byte data tambahan** yang ditempelkan (appended) **setelah** akhir struktur MP4 resmi — teknik klasik menyembunyikan data di dalam file media lain.

### Ekstraksi Data Tersembunyi

```bash
tail -c 7487 challenge-1794812965658.mp4 > hidden_data.bin
file hidden_data.bin
# hidden_data.bin: data

xxd hidden_data.bin | head -50
```

Isi `hidden_data.bin` ternyata berupa:

1. **Teks puisi riddle** (plaintext):
   ```
   A video I leave for the fools who ascend,
   but films become fangs when the first bytes you bend.
   Strike the head from the reel, sixty-four runes overwrite,
   and the elf beneath wakes to greet you tonight.
   ```

2. **String hex ASCII sepanjang 128 karakter** yang merupakan representasi teks dari **64 byte ELF header**:
   ```
   7f454c4602010100000000000000000002003e0001000000163ed60000000000de3d960000000000000000000000000000000000400038000100000000000000
   ```
   (`7f 45 4c 46` adalah magic bytes standar ELF — `\x7fELF`)

3. Data biner mentah menyerupai **kode assembly x86-64** (pola instruksi seperti push/pop/mov/syscall) mengikuti setelahnya.

### Interpretasi Riddle

> *"Strike the head from the reel, sixty-four runes overwrite, and the elf beneath wakes"*

- **"Reel"** = gulungan film = **video asli** (`.mp4` utuh)
- **"Head"** = 64 byte pertama dari file video
- **"Sixty-four runes overwrite"** = timpa 64 byte pertama video dengan 64 byte header ELF yang sudah di-decode dari hex text

Dengan kata lain: **file video yang kita miliki sebenarnya adalah file ELF (executable) yang 64 byte headernya sengaja dirusak/digantikan dengan header MP4**, supaya terlihat seperti video biasa. Header ELF asli disembunyikan dalam bentuk teks hex di data yang di-append.

---

## 🔧 3. Rekonstruksi File ELF

### Percobaan Pertama (Gagal)

Percobaan awal menggabungkan header ELF hasil decode dengan **body dari `hidden_data.bin`** (7487 byte yang di-extract):

```python
with open("hidden_data.bin", "rb") as f:
    data = f.read()

marker = b"7f454c46"
idx = data.find(marker)
hex_text = data[idx:idx+128]
header_bytes = bytes.fromhex(hex_text.decode())

rest_start = idx + 128
while data[rest_start] in (0x0a, 0x0d, 0x20):
    rest_start += 1
body_bytes = data[rest_start:]

elf_data = header_bytes + body_bytes
with open("extracted.elf", "wb") as f:
    f.write(elf_data)
```

Hasil: file ELF terbentuk (7208 bytes), tapi:

```bash
file extracted.elf
# ELF 64-bit LSB executable, x86-64, version 1 (SYSV), 
# can't read elf program headers at 9846238, no section header
```

Header ELF menunjuk ke offset program header (`e_phoff`) di angka **~9.8 juta** — jauh melebihi ukuran file 7208 byte. Ini mengindikasikan body yang benar bukan cuma 7487 byte dari `hidden_data.bin`, melainkan **keseluruhan file video asli** (~9.8MB), sesuai dengan kata "reel" di riddle yang merujuk pada video utuh.

### Percobaan Kedua (Berhasil)

```python
# Ambil 64-byte header ELF dari hex text
with open("hidden_data.bin", "rb") as f:
    hidden = f.read()

marker = b"7f454c46"
idx = hidden.find(marker)
hex_text = hidden[idx:idx+128]
header_bytes = bytes.fromhex(hex_text.decode())

# Ambil SELURUH file video asli
with open("challenge-1794812965658.mp4", "rb") as f:
    video = f.read()

# Timpa 64 byte pertama video dengan header ELF
new_elf = header_bytes + video[64:]

with open("final.elf", "wb") as f:
    f.write(new_elf)
```

```bash
file final.elf
# ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, ...

chmod +x final.elf
./final.elf
```

File berhasil dikenali sebagai **ELF executable yang valid** dan bisa dijalankan.

---

## 🎮 4. Menyelesaikan Mini-Game Tersembunyi

Menjalankan `final.elf` ternyata membuka sebuah **mini-game interaktif bergaya Sokoban** yang di-render langsung di terminal menggunakan karakter dan warna ANSI.

### Elemen Game

- **Kotak-kotak berwarna** (direpresentasikan sebagai blok vertikal berwarna) dengan label huruf: **A, B, C, D**
- **Tile tujuan** berlabel huruf yang tersebar di board dalam dua klaster: `B C D` dan `F G H I J`
- **`@`** merepresentasikan posisi pemain

### Instruksi Game

> *"To get the flag, push crates A B C D onto letter tiles. Their final positions must ascend from left to right."*

Pemain harus mendorong keempat kotak (A, B, C, D) ke tile-tile berhuruf mana pun, dengan syarat: ketika posisi akhir seluruh kotak dibaca **dari kiri ke kanan**, urutan huruf tile yang ditempatinya harus **menaik secara alfabetis**.

### Kontrol

Game dikendalikan dengan tombol **WASD** standar:
- `W` = atas
- `A` = kiri
- `S` = bawah
- `D` = kanan

Mekanisme sokoban klasik berlaku: pemain hanya bisa **mendorong** kotak (tidak bisa menarik), sehingga strategi memerlukan pemosisian diri di sisi berlawanan dari arah dorong yang diinginkan.

### Penyelesaian

Setelah mendorong setiap kotak ke posisi tile yang tepat sehingga urutan akhirnya ascending dari kiri ke kanan, game menampilkan flag:

```
BCA-BGHCD
```

---

## 🏁 Flag

```
BCA-BGHCD
```

---

## 🧠 Pelajaran Keamanan & Forensik

1. **Perbandingan metadata vs ukuran file aktual** adalah teknik dasar yang sangat efektif untuk mendeteksi data tersembunyi (appended data) di file media. Selisih antara `offset + size` resmi dan ukuran file sebenarnya langsung mengarah ke byte count data yang disisipkan.
2. **Polyglot file** (file yang valid sebagai dua format sekaligus, atau yang menyembunyikan satu format di dalam format lain) adalah teknik steganografi klasik. Di sini, sebuah file ELF disamarkan sebagai MP4 dengan cara merusak/mengganti 64 byte header-nya.
3. **Riddle/clue berbasis bahasa kiasan** ("reel", "head", "runes") sering kali memetakan langsung ke istilah teknis (reel = file asli, head = header, runes = bytes dalam representasi hex) — membaca ulang petunjuk setelah menemukan data mentah sangat membantu interpretasi langkah selanjutnya.
4. **Analisis tidak selalu linear** — strategi forensik yang sistematis (cek metadata → cek visual → cek audio → cek appended data) penting untuk mempersempit kemungkinan, alih-alih menebak secara acak.

---

## 🛠️ Tools yang Digunakan

- `exiftool` — analisis metadata file media
- `ffprobe` / `ffmpeg` — analisis stream, ekstraksi audio, ekstraksi frame
- `tail`, `xxd` — ekstraksi dan inspeksi data biner mentah
- `tesseract` (OCR) — pengecekan teks tersembunyi di frame video (hasil negatif, tapi tetap langkah valid untuk eliminasi kemungkinan)
- `sox` — pembuatan spectrogram audio (hasil negatif)
- Python (`bytes.fromhex`, manipulasi biner) — rekonstruksi file ELF dari data hex dan video asli
- Terminal interaktif — menyelesaikan mini-game Sokoban untuk mendapatkan flag akhir