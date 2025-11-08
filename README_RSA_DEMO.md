# RSA Cryptography Demonstration Tool

A professional tkinter-based GUI application for demonstrating RSA encryption and decryption, designed for EECE 455 - Cryptography and Network Security course presentations.

## Features

- **Interactive Key Generation**: Generate RSA key pairs with configurable bit sizes (256, 512, 1024 bits)
- **Step-by-Step Key Details**: View the complete RSA key generation process including:
  - Prime number generation (p, q)
  - Modulus calculation (n = p × q)
  - Euler's totient function (φ(n))
  - Public and private exponent calculation
- **Encryption**: Encrypt plaintext messages using the public key
- **Decryption**: Decrypt ciphertext using the private key
- **Mathematical Explanations**: See the mathematical formulas and calculations for each operation
- **Professional UI**: Clean, modern interface suitable for presentations

## Requirements

- Python 3.6+
- tkinter (usually included with Python)
- The `RSA.py` module (included in the project)

## Usage

1. Run the application:
   ```bash
   python rsa_demo.py
   ```

2. **Generate Keys**:
   - Select desired key size from the dropdown (256, 512, or 1024 bits)
   - Click "Generate RSA Keys"
   - Wait for key generation (may take a few seconds for larger keys)
   - View the detailed key generation process in the Key Details panel

3. **Encrypt a Message**:
   - Enter your plaintext message in the "Plaintext Message" field
   - Click "Encrypt"
   - View the ciphertext (in hexadecimal format)
   - A popup will show the mathematical encryption process

4. **Decrypt a Message**:
   - After encryption, click "Decrypt"
   - View the decrypted message
   - A popup will show the mathematical decryption process

5. **Clear All**: Click "Clear All" to reset all input fields

## For Presentations

This tool is ideal for demonstrating:
- How RSA key generation works
- The mathematical foundation of RSA
- The encryption/decryption process
- The relationship between public and private keys

## Notes

- Smaller key sizes (256-512 bits) are recommended for demo purposes as they generate faster
- In production, RSA keys should be at least 2048 bits
- This implementation uses raw RSA without padding (for educational purposes only)
- Real-world RSA implementations use padding schemes like OAEP or PKCS#1

## Technical Details

The application uses:
- Extended Euclidean Algorithm for modular inverse calculation
- Miller-Rabin primality test for prime generation
- Modular exponentiation for encryption/decryption
- Threading to prevent UI freezing during key generation

