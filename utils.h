#ifndef UTILS_H
#define UTILS_H

#include<vector>
#include<string>
#include<cstdint>
#include <fstream>

// Converts a standard string into a byte vector.
std::vector<uint8_t> stringToBytes(const std::string& input);

// Helper function to output a byte vector in 2-digit hexadecimal format.
void printHex(const std::vector<uint8_t> & data);

// Generates a secure, random 16-byte encryption key using the OS /dev/urandom.
std::vector<uint8_t> generateRandomKey();

// Pads the input byte vector using PKCS#7 standard so its length is a multiple of 16 bytes.
std::vector<uint8_t> padPKCS7(const std::vector<uint8_t>& input);

// Splits a flat sequence of bytes into an array of 16-byte blocks for AES processing.
std::vector<std::vector<uint8_t>> splitBlocks(const std::vector<uint8_t>& data);

// Saves the raw 16-byte encryption key to a binary file named "key.bin".
void saveKeyToFile(const std::vector<uint8_t>& key);

// Removes PKCS#7 padding from a decrypted byte vector to restore the original data length.
std::vector<uint8_t> unpadPKCS7(const std::vector<uint8_t>& input);

#endif