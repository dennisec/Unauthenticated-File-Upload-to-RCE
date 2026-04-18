# Magento PolyShell RCE - Unauthenticated File Upload to RCE Mass SCanner

<img width="1800" height="1005" alt="image" src="https://github.com/user-attachments/assets/f58f8080-e4ad-4247-90be-187c27dcf47d" />

**Version:** 1.0  
**Target:** Magento Open Source / Adobe Commerce (semua versi sebelum patch APSB25-94)

> ⚠️ **Peringatan:** Tool ini hanya untuk pengujian keamanan yang **sah** (authorized penetration testing). Gunakan hanya pada sistem yang Anda miliki izin tertulis. Penyalahgunaan tool ini melanggar hukum.

## 🔍 Deskripsi

PolyShell adalah kerentanan *unauthenticated unrestricted file upload* pada Magento yang memungkinkan penyerang mengunggah file polyglot (gambar + PHP) melalui REST API. Dalam kondisi konfigurasi server yang lemah, file dapat diakses dan dieksekusi, menyebabkan **Remote Code Execution (RCE)**.

Tool ini secara otomatis:
- Mendeteksi SKU produk via GraphQL
- Membuat guest cart
- Mengunggah 22 varian polyglot (berbagai ekstensi + trik titik)
- Memeriksa akses publik file
- Mengeksekusi perintah RCE jika shell bekerja
- Menyimpan target rentan ke `vuln.txt`

## 📦 Instalasi

```bash
git clone https://github.com/your-repo/magento-polyshell-rce.git
cd magento-polyshell-rce
pip install -r requirements.txt
