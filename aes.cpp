#include "aes.h"
#include "sbox.h"
#include "key_expansion.h"
#include <algorithm>
#include <iostream>
#include <iomanip>

// Helper function to cleanly print the 4x4 AES state matrix to the log stream.
static void printState(const char* step, uint8_t state[4][4], std::ostream* logStream) {
    if (!logStream) return;
    *logStream << "  [" << step << "] State: " << std::endl;
    for(int i=0; i<4; i++) {
        *logStream << "    ";
        for(int j=0; j<4; j++) {
            *logStream << std::hex << std::setw(2) << std::setfill('0') << (int)state[i][j] << " ";
        }
        *logStream << std::endl;
    }
    *logStream << std::dec;
}

// Performs Galois Field (GF(2^8)) multiplication, required for the MixColumns step.
static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for(int i=0;i<8;i++){
        if(b & 1) p ^= a;
        bool hi = a & 0x80;
        a <<= 1;
        if(hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

// Applies the non-linear S-box substitution to each byte of the 4x4 state matrix.
static void SubBytes(uint8_t state[4][4]){
    for(int i=0;i<4;i++)
        for(int j=0;j<4;j++)
            state[i][j] = sbox[state[i][j]];
}

// Cyclically shifts the rows of the state matrix to the left to provide diffusion.
static void ShiftRows(uint8_t state[4][4]){
    uint8_t temp;

    temp = state[1][0];
    for(int i=0;i<3;i++) state[1][i] = state[1][i+1];
    state[1][3] = temp;

    std::swap(state[2][0], state[2][2]);
    std::swap(state[2][1], state[2][3]);

    temp = state[3][3];
    for(int i=3;i>0;i--) state[3][i] = state[3][i-1];
    state[3][0] = temp;
}

// Mixes the columns of the state matrix by multiplying it with a fixed polynomial in GF(2^8).
static void MixColumns(uint8_t state[4][4]){
    uint8_t temp[4];

    for(int i=0;i<4;i++){
        temp[0] = gmul(2,state[0][i]) ^ gmul(3,state[1][i]) ^ state[2][i] ^ state[3][i];
        temp[1] = state[0][i] ^ gmul(2,state[1][i]) ^ gmul(3,state[2][i]) ^ state[3][i];
        temp[2] = state[0][i] ^ state[1][i] ^ gmul(2,state[2][i]) ^ gmul(3,state[3][i]);
        temp[3] = gmul(3,state[0][i]) ^ state[1][i] ^ state[2][i] ^ gmul(2,state[3][i]);

        for(int j=0;j<4;j++)
            state[j][i] = temp[j];
    }
}

// XORs the 4x4 state matrix with the appropriate 16-byte round key.
static void AddRoundKey(uint8_t state[4][4], uint8_t* roundKey){
    for(int i=0;i<4;i++)
        for(int j=0;j<4;j++)
            state[j][i] ^= roundKey[i*4+j];
}

// Core AES-128 encryption algorithm. Transforms a 16-byte plaintext block into ciphertext
// via 10 rounds of substitution, shifting, mixing, and key addition.
void AES_encrypt(std::vector<uint8_t>& input,
                 const std::vector<uint8_t>& key, std::ostream* logStream){

    uint8_t state[4][4];

    for(int i=0;i<16;i++)
        state[i%4][i/4] = input[i];

    uint8_t expandedKeys[176];
    KeyExpansion(key.data(), expandedKeys);

    AddRoundKey(state, expandedKeys);
    printState("Initial AddRoundKey", state, logStream);

    for(int round=1; round<=9; round++){
        SubBytes(state);
        if (logStream) { *logStream << "Round " << round << ":\n"; }
        printState("After SubBytes", state, logStream);
        ShiftRows(state);
        printState("After ShiftRows", state, logStream);
        MixColumns(state);
        printState("After MixColumns", state, logStream);
        AddRoundKey(state, expandedKeys + round*16);
        printState("After AddRoundKey", state, logStream);
    }

    SubBytes(state);
    if (logStream) { *logStream << "Round 10:\n"; }
    printState("After SubBytes", state, logStream);
    ShiftRows(state);
    printState("After ShiftRows", state, logStream);
    AddRoundKey(state, expandedKeys + 160);
    printState("Final State", state, logStream);

    for(int i=0;i<16;i++)
        input[i] = state[i%4][i/4];
}

// Reverses the S-box substitution using the Inverse S-box.
static void InvSubBytes(uint8_t state[4][4]){
    for(int i=0;i<4;i++)
        for(int j=0;j<4;j++)
            state[i][j] = inv_sbox[state[i][j]];
}

// Reverses the ShiftRows operation by cyclically shifting rows to the right.
static void InvShiftRows(uint8_t state[4][4]){
    uint8_t temp;

    temp = state[1][3];
    for(int i=3;i>0;i--) state[1][i] = state[1][i-1];
    state[1][0] = temp;

    std::swap(state[2][0], state[2][2]);
    std::swap(state[2][1], state[2][3]);

    temp = state[3][0];
    for(int i=0;i<3;i++) state[3][i] = state[3][i+1];
    state[3][3] = temp;
}

// Reverses the MixColumns operation by multiplying with the inverse polynomial in GF(2^8).
static void InvMixColumns(uint8_t state[4][4]){
    uint8_t temp[4];

    for(int i=0;i<4;i++){
        temp[0] = gmul(0x0e,state[0][i]) ^ gmul(0x0b,state[1][i]) ^ gmul(0x0d,state[2][i]) ^ gmul(0x09,state[3][i]);
        temp[1] = gmul(0x09,state[0][i]) ^ gmul(0x0e,state[1][i]) ^ gmul(0x0b,state[2][i]) ^ gmul(0x0d,state[3][i]);
        temp[2] = gmul(0x0d,state[0][i]) ^ gmul(0x09,state[1][i]) ^ gmul(0x0e,state[2][i]) ^ gmul(0x0b,state[3][i]);
        temp[3] = gmul(0x0b,state[0][i]) ^ gmul(0x0d,state[1][i]) ^ gmul(0x09,state[2][i]) ^ gmul(0x0e,state[3][i]);

        for(int j=0;j<4;j++)
            state[j][i] = temp[j];
    }
}

// Core AES-128 decryption algorithm. Transforms a 16-byte ciphertext block back into plaintext
// by applying the inverse transformations in reverse round order.
void AES_decrypt(std::vector<uint8_t>& input, const std::vector<uint8_t>& key, std::ostream* logStream){
    uint8_t state[4][4];

    for(int i=0;i<16;i++)
        state[i%4][i/4] = input[i];

    uint8_t expandedKeys[176];
    KeyExpansion(key.data(), expandedKeys);

    AddRoundKey(state, expandedKeys + 160);
    printState("Initial AddRoundKey", state, logStream);

    for(int round=9; round>=1; round--){
        InvShiftRows(state);
        if (logStream) { *logStream << "Round " << 10-round << ":\n"; }
        printState("After InvShiftRows", state, logStream);
        InvSubBytes(state);
        printState("After InvSubBytes", state, logStream);
        AddRoundKey(state, expandedKeys + round*16);
        printState("After AddRoundKey", state, logStream);
        InvMixColumns(state);
        printState("After InvMixColumns", state, logStream);
    }

    InvShiftRows(state);
    if (logStream) { *logStream << "Round 10:\n"; }
    printState("After InvShiftRows", state, logStream);
    InvSubBytes(state);
    printState("After InvSubBytes", state, logStream);
    AddRoundKey(state, expandedKeys);
    printState("Final State", state, logStream);

    for(int i=0;i<16;i++)
        input[i] = state[i%4][i/4];
}
