#include<iostream>
#include<iomanip>
#include<fstream>
#include "utils.h"

// Converts a string to a byte vector.
std::vector<uint8_t> stringToBytes(const std::string& input){
    std::vector<uint8_t> bytes(16,0);

    for(size_t i = 0; i < input.size() && i < 16;i++){
        bytes[i] = static_cast<uint8_t>(input[i]);
    }
    return bytes;
}

// Iterates through the byte array and prints each byte as a zero-padded 2-digit hex value.
void printHex(const std::vector<uint8_t>& data){
    for(auto b: data){
        std::cout<<std::hex << std::setw(2) 
                << std::setfill('0') << (int)b;
    }
    std::cout<<std::endl;
}

// Generates 16 random bytes by reading securely from /dev/urandom.
std::vector<uint8_t> generateRandomKey(){
    std::vector<uint8_t> key(16);
    std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
    urandom.read(reinterpret_cast<char *>(key.data()),16);

    return key;
}

// Writes the 16-byte key raw binary data into a file named "key.bin".
void saveKeyToFile(const std::vector<uint8_t>& key) {
    std::ofstream out("key.bin", std::ios::binary);
    out.write(reinterpret_cast<const char*>(key.data()), key.size());
    out.close();
}

// PKCS#7 Padding: calculates how many bytes are missing to reach the next multiple of 16,
// then appends that exact byte value that many times.
std::vector<uint8_t> padPKCS7(const std::vector<uint8_t>&input){
    std::vector<uint8_t> padded = input;

    uint8_t padLen = 16 - (input.size()%16);
    for(int i=0;i<padLen;i++){
        padded.push_back(padLen);
    }
    return padded;
}

// Chunks a large continuous byte vector into multiple discrete 16-byte vectors.
std::vector<std::vector<uint8_t>> splitBlocks(const std::vector<uint8_t>& data){
    std::vector<std::vector<uint8_t>> blocks;

    for(int i=0;i<data.size();i+=16){
        std::vector<uint8_t> block(16);
        for(int j=0;j<16;j++){
            block[j] = data[i+j];
        }
        blocks.push_back(block);
    }
    return blocks;
}

// Evaluates the value of the final byte to determine padding length, validates it,
// and returns a new vector with the padding stripped off.
std::vector<uint8_t> unpadPKCS7(const std::vector<uint8_t>& input){
    if (input.empty()) return input;
    uint8_t padLen = input.back();
    if (padLen > 16 || padLen == 0) return input;
    for (size_t i = input.size() - padLen; i < input.size(); i++) {
        if (input[i] != padLen) return input;
    }
    return std::vector<uint8_t>(input.begin(), input.end() - padLen);
}
