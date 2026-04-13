#include "aes.h"
#include "utils.h"
#include <iostream>
#include <string>
#include <vector>
#include <cstdint>
#include <fstream>

// Main entry point of the AES encryption and decryption program.
int main() {
    std::string plaintext;
    std::cout << "Enter plaintext: ";
    std::getline(std::cin, plaintext);

    std::cout << "Do you want to save detailed state changes to a file for analysis? (y/n): ";
    std::string verboseStr;
    std::getline(std::cin, verboseStr);
    bool saveLog = (verboseStr == "y" || verboseStr == "Y");

    std::ofstream outFile;
    std::ostream* logStream = nullptr;
    if (saveLog) {
        outFile.open("aes_analysis.txt");
        if (outFile.is_open()) {
            logStream = &outFile;
            std::cout << "[k] Analysis details will be saved to 'aes_analysis.txt'.\n";
        } else {
            std::cout << "[-] Failed to open 'aes_analysis.txt' for logging.\n";
        }
    }

    // Convert to bytes (no 16 limit now)
    // Convert the user's plaintext string into a vector of raw bytes.
    std::vector<uint8_t> inputBytes(plaintext.begin(), plaintext.end());

    // Padding
    // Apply PKCS#7 padding so the data length is a multiple of 16 bytes.
    auto padded = padPKCS7(inputBytes);

    // Split into blocks
    // Break the padded byte array into manageable 16-byte blocks for AES processing.
    auto blocks = splitBlocks(padded);

    // Generate key
    // Securely generate a 16-byte encryption key.
    auto keyBytes = generateRandomKey();
    // Persist the generated key to a local file for future access/decryption.
    saveKeyToFile(keyBytes);

    std::cout << "\n[0] The encryption key has been safely generated and saved to 'key.bin'.\n";
    std::cout << "Key: ";
    printHex(keyBytes);

    // Encrypt each block
    // Holds the final appended ciphertext blocks.
    std::vector<uint8_t> ciphertext;
    
    if (logStream) *logStream << "=== START ENCRYPTION ===\n";
    std::cout << "\n--- Encryption Process ---\n";
    for (auto& block : blocks) {
        if (logStream) *logStream << "\n--- Encrypting New Block ---\n";
        // Perform AES-128 encryption on the current block.
        AES_encrypt(block, keyBytes, logStream);
        std::cout << "Encrypted Block: ";
        printHex(block);
        ciphertext.insert(ciphertext.end(), block.begin(), block.end());
    }

    std::cout << "\nFinal Ciphertext: ";
    printHex(ciphertext);

    std::cout << "\n\nDo you want to decrypted this ciphertext back to plaintext? (y/n): ";
    std::string decryptStr;
    std::getline(std::cin, decryptStr);
    
    if (decryptStr == "y" || decryptStr == "Y") {
        if (logStream) *logStream << "\n=== START DECRYPTION ===\n";
        std::cout << "\n--- Decryption Process ---\n";
        // Split the ciphertext back into 16-byte chunks for block-by-block decryption.
        auto decBlocks = splitBlocks(ciphertext);
        std::vector<uint8_t> decryptedPadded;

        for (auto& block : decBlocks) {
            if (logStream) *logStream << "\n--- Decrypting New Block ---\n";
            // Perform AES-128 decryption on the current ciphertext block.
            AES_decrypt(block, keyBytes, logStream);
            std::cout << "Decrypted Block: ";
            printHex(block);
            decryptedPadded.insert(decryptedPadded.end(), block.begin(), block.end());
        }

        // Strip the PKCS#7 padding bytes from the end of the decrypted data to restore the exact original message.
        auto decrypted = unpadPKCS7(decryptedPadded);
        std::string decryptedText(decrypted.begin(), decrypted.end());
        std::cout << "\n[0] Decrypted Text: " << decryptedText << std::endl;
    } else {
        std::cout << "\nExiting without decryption.\n";
    }

    if (outFile.is_open()) {
        outFile.close();
    }
}
