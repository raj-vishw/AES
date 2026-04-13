#ifndef KEY_EXPANSION_H
#define KEY_EXPANSION_H

#include <cstdint>

// Generates the full expanded key schedule (176 bytes = 11 round keys) from the initial 16-byte key.
void KeyExpansion(const uint8_t* key, uint8_t* expandedKeys);

#endif