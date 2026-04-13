#ifndef AES_H
#define AES_H

#include<vector>
#include<cstdint>
#include<ostream>

// Encrypts a single 16-byte block of plaintext using AES-128.
// Optionally outputs the internal 4x4 state matrix to logStream for analysis.
void AES_encrypt(std::vector<uint8_t> &input, const std::vector<uint8_t> &key, std::ostream* logStream = nullptr);

// Decrypts a single 16-byte block of ciphertext back into plaintext using AES-128.
// Optionally outputs the internal 4x4 state matrix to logStream for analysis.
void AES_decrypt(std::vector<uint8_t> &input, const std::vector<uint8_t> &key, std::ostream* logStream = nullptr);

#endif
