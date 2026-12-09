# C++ OpenSSL AES-128-CBC Encryption

مثال متكامل وحديث بلغة **C++** لاستخدام واجهة **OpenSSL EVP (`EVP_aes_128_cbc`)** في توليد مفتاح وIV عشوائيين (`RAND_bytes`) وتشفير النصوص وفك تشفيرها بالكامل مع حشو PKCS#7.

## المتطلبات والبناء
- OpenSSL 3.x (أو 1.1.1+)
- بناء بـ `g++`:
  ```bash
  g++ -std=c++17 AESCrypto.cpp -lcrypto -o aescrypto
  ./aescrypto
  ```
- أو فتح `AESCrypto.sln` في Visual Studio مع ربط OpenSSL.
