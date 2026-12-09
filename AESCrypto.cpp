#include <openssl/evp.h>
#include <openssl/rand.h>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> aes128_cbc_encrypt(
    const std::string& plaintext,
    const unsigned char key[16],
    const unsigned char iv[16]
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to allocate EVP_CIPHER_CTX");

    std::vector<unsigned char> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0;
    int total_len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES encryption failed");
    }
    total_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES encryption finalization failed");
    }
    total_len += len;
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(total_len);
    return ciphertext;
}

std::string aes128_cbc_decrypt(
    const std::vector<unsigned char>& ciphertext,
    const unsigned char key[16],
    const unsigned char iv[16]
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to allocate EVP_CIPHER_CTX");

    std::vector<unsigned char> plaintext(ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0;
    int total_len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES decryption failed");
    }
    total_len = len;

    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES decryption finalization failed");
    }
    total_len += len;
    EVP_CIPHER_CTX_free(ctx);

    return std::string(reinterpret_cast<const char*>(plaintext.data()), total_len);
}

void print_hex(const std::string& label, const unsigned char* data, size_t len) {
    std::cout << label;
    for (size_t i = 0; i < len; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    std::cout << std::dec << '\n';
}

}  // namespace

int main() {
    unsigned char key[16];
    unsigned char iv[16];

    if (RAND_bytes(key, sizeof(key)) != 1 || RAND_bytes(iv, sizeof(iv)) != 1) {
        std::cerr << "Failed to generate random key/IV\n";
        return 1;
    }

    const std::string message = "Hello, OpenSSL AES-128-CBC!";
    const auto ciphertext = aes128_cbc_encrypt(message, key, iv);
    const std::string recovered = aes128_cbc_decrypt(ciphertext, key, iv);

    print_hex("Key (128-bit):  ", key, sizeof(key));
    print_hex("IV  (128-bit):  ", iv, sizeof(iv));
    print_hex("Ciphertext hex: ", ciphertext.data(), ciphertext.size());
    std::cout << "Decrypted text: " << recovered << '\n';
    return 0;
}
