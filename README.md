# AES Encryption & Decryption (C++)

This project implements the Advanced Encryption Standard (AES) algorithm in C++ from scratch. It supports PKCS#7 padding and can encrypt/decrypt variable-length text inputs.

## Features
- **AES-128 Encryption & Decryption:** Core AES transformations including `SubBytes`, `ShiftRows`, `MixColumns`, and `AddRoundKey`.
- **PKCS#7 Padding:** Automatically pads input to ensure it is a multiple of the 16-byte block size.
- **Random Key Generation:** Securely generates a random 16-byte key using `/dev/urandom` and saves it to `key.bin`.
- **Verbose Analysis Mode:** Option to save detailed state changes (4x4 matrix) at every step of the encryption and decryption rounds to an `aes_analysis.txt` file for educational purposes or debugging.

## Project Structure
- `main.cpp`: Entry point of the application, handles user input, padding, and orchestrates encryption/decryption.
- `aes.h` / `aes.cpp`: Contains the core AES algorithms (`AES_encrypt`, `AES_decrypt`) and their inverse operations.
- `key_expansion.h` / `key_expansion.cpp`: Implements the AES Key Expansion schedule.
- `sbox.h`: Contains the standard AES S-Box and Inverse S-Box tables.
- `utils.h` / `utils.cpp`: Helper functions for byte manipulation, hex printing, PKCS#7 padding, and key generation.

## Compilation
To compile the project, run the following command in the terminal:

```bash
g++ main.cpp aes.cpp key_expansion.cpp utils.cpp -o aes
```

## Usage
Run the compiled executable:

```bash
./aes
```

### Example Execution Flow
1. **Input Plaintext**: You will be prompted to enter the text you want to encrypt.
2. **Analysis Mode**: The program asks: `Do you want to save detailed state changes to a file for analysis? (y/n):`
   - If `y`, it generates `aes_analysis.txt` containing the state matrix after every AES operation in every round.
3. **Encryption**: The program generates a random key, saves it to `key.bin`, encrypts your input, and displays the final ciphertext in hex format.
4. **Decryption**: It will then ask: `Do you want to decrypt this ciphertext back to plaintext? (y/n):`
   - If `y`, it decrypts the ciphertext, unpads it, and displays the original plaintext.

## Files Generated During Execution
- `key.bin`: The 16-byte raw binary encryption key used for the session.
- `aes_analysis.txt`: (Optional) Detailed trace of the AES internal 4x4 state matrix per round.
