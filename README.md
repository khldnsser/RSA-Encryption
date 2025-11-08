# RSA Cryptography Demonstration Tool

A professional tkinter-based GUI application for demonstrating RSA encryption and decryption, designed for **EECE 455 - Cryptography and Network Security** course presentations.

## 📋 Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Running the Application](#running-the-application)
- [Usage Guide](#usage-guide)
- [Project Structure](#project-structure)
- [Technical Details](#technical-details)

## ✨ Features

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

## 🔧 Requirements

- **Python 3.6+** (Python 3.14 tested)
- **tkinter** - GUI library (installation instructions below)
- **secrets** - Python standard library (included with Python 3.6+)

## 📦 Installation

### macOS (Homebrew)

If you're using Homebrew Python and encounter a `ModuleNotFoundError: No module named '_tkinter'`, install tkinter support:

```bash
brew install python-tk
```

### Linux (Ubuntu/Debian)

```bash
sudo apt-get install python3-tk
```

### Linux (Fedora/RHEL)

```bash
sudo dnf install python3-tkinter
```

### Windows

tkinter is usually included with Python installations on Windows. If not available, reinstall Python and ensure "tcl/tk and IDLE" is selected during installation.

### Verify Installation

Test that tkinter is available:

```bash
python3 -c "import tkinter; print('tkinter is available!')"
```

## 🚀 Running the Application

1. **Navigate to the project directory:**
   ```bash
   cd "/path/to/Project"
   ```

2. **Run the application:**
   ```bash
   python rsa_demo.py
   ```

   Or if `python` points to Python 3:
   ```bash
   python3 rsa_demo.py
   ```

3. **The GUI window should open** displaying the RSA demonstration interface.

## 📖 Usage Guide

### Step 1: Generate RSA Keys

1. Select your desired key size from the dropdown menu:
   - **256 bits** - Fastest, for quick demos
   - **512 bits** - Recommended for presentations
   - **1024 bits** - Slower, but more realistic
2. Click **"Generate RSA Keys"**
3. Wait for key generation (may take a few seconds for larger keys)
4. View the detailed key generation process in the **Key Details** panel, including:
   - Prime numbers p and q
   - Modulus n = p × q
   - Euler's totient function φ(n)
   - Public exponent e (65537)
   - Private exponent d

### Step 2: Encrypt a Message

1. Enter your plaintext message in the **"Plaintext Message"** field
2. Click **"Encrypt"**
3. The ciphertext will appear in hexadecimal format in the **"Ciphertext (hex)"** field
4. A popup dialog will show the mathematical encryption process:
   - Plaintext converted to integer
   - Encryption formula: c = m^e mod n
   - Resulting ciphertext

### Step 3: Decrypt a Message

1. After encryption, click **"Decrypt"**
2. The decrypted message will appear in the **"Decrypted Message"** field
3. A popup dialog will show the mathematical decryption process:
   - Ciphertext as integer
   - Decryption formula: m = c^d mod n
   - Verification that the message matches the original

### Clear All

Click **"Clear All"** to reset all input fields and start fresh.

## 📁 Project Structure

```
Project/
├── RSA.py              # Core RSA implementation
├── rsa_demo.py         # GUI application
├── README.md           # This file
├── README_RSA_DEMO.md  # Detailed documentation
├── LICENSE             # License file
└── .gitignore          # Git ignore patterns
```

## 🔬 Technical Details

### RSA Implementation (`RSA.py`)

- **Extended Euclidean Algorithm**: Calculates modular inverse for private key generation
- **Miller-Rabin Primality Test**: Probabilistic test for generating large prime numbers
- **Modular Exponentiation**: Efficient encryption/decryption using `pow(base, exp, mod)`

### GUI Application (`rsa_demo.py`)

- **Threading**: Key generation runs in a separate thread to prevent UI freezing
- **Real-time Updates**: Mathematical explanations shown for each operation
- **Error Handling**: User-friendly error messages for invalid inputs

## ⚠️ Important Notes

- **Educational Purpose**: This implementation uses raw RSA without padding (for educational purposes only)
- **Key Sizes**: 
  - Demo: 256-512 bits (faster generation)
  - Production: 2048+ bits (recommended for security)
- **Real-world Usage**: Production RSA implementations use padding schemes like OAEP or PKCS#1
- **Message Length**: Messages must be shorter than the key size (in bytes)

## 🎓 For Presentations

This tool is ideal for demonstrating:
- How RSA key generation works step-by-step
- The mathematical foundation of RSA cryptography
- The encryption/decryption process with visual feedback
- The relationship between public and private keys
- Why large prime numbers are essential for security

## 🐛 Troubleshooting

### "ModuleNotFoundError: No module named '_tkinter'"

**macOS (Homebrew):**
```bash
brew install python-tk
```

**Linux:**
```bash
# Ubuntu/Debian
sudo apt-get install python3-tk

# Fedora/RHEL
sudo dnf install python3-tkinter
```

### "Message too long for raw RSA"

Reduce the message length or use a larger key size. For longer messages, consider splitting into chunks (not implemented in this demo).

### Application runs slowly

Use smaller key sizes (256 or 512 bits) for faster key generation during demos.

## 📄 License

See the [LICENSE](LICENSE) file for details.

## 👤 Author

EECE 455 - Cryptography and Network Security Project

---

**Note**: This is an educational demonstration tool. For production use, always use well-tested cryptographic libraries and proper padding schemes.

