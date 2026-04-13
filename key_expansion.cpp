#include "key_expansion.h"
#include "sbox.h"

// Round constant array (Rcon) used during the key expansion process to eliminate symmetry.
static const uint8_t Rcon[11] = {
0x00,0x01,0x02,0x04,0x08,0x10,
0x20,0x40,0x80,0x1B,0x36
};

// Implementation of AES-128 Key Expansion algorithm.
// Generates 11 round keys (176 bytes total) from the original 16-byte key.
void KeyExpansion(const uint8_t* key, uint8_t* expandedKeys) {

    for(int i=0;i<16;i++)
        expandedKeys[i] = key[i];

    int bytesGenerated = 16;
    int rconIteration = 1;
    uint8_t temp[4];

    while(bytesGenerated < 176) {

        for(int i=0;i<4;i++)
            temp[i] = expandedKeys[i + bytesGenerated - 4];

        if(bytesGenerated % 16 == 0) {

            // RotWord
            uint8_t t = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = t;

            // SubWord
            for(int i=0;i<4;i++)
                temp[i] = sbox[temp[i]];

            temp[0] ^= Rcon[rconIteration++];
        }

        for(int i=0;i<4;i++) {
            expandedKeys[bytesGenerated] =
                expandedKeys[bytesGenerated - 16] ^ temp[i];
            bytesGenerated++;
        }
    }
}