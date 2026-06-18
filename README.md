# 🔐 Password Strength Checker (Task 03)

A professional, feature-rich Python command-line utility and interactive tool that evaluates password strength. It scores passwords based on length, complexity, Shannon entropy, sequential/repeating pattern checks, and checks for breaches in the official *Have I Been Pwned* database using privacy-preserving K-Anonymity.

---

## 🌟 Features

1. **Comprehensive Complexity Grading**:
   - **Length Evaluation**: Flags passwords shorter than 8 characters, recommends 12+ characters.
   - **Character Diversity**: Checks for Uppercase `(A-Z)`, Lowercase `(a-z)`, Digits `(0-9)`, and Special Characters (punctuation/symbols).
2. **Shannon Entropy Calculation**:
   - Calculates the bits of entropy based on the size of the character pool used and password length ($E = L \log_2(R)$).
   - Classifies strength scientifically (e.g., <28 bits is very weak, >=80 bits is very strong).
3. **Smart Local Pattern Audits**:
   - Detects repeating characters (e.g., `aaaaaa`).
   - Identifies alphabetical/numerical sequential runs (e.g., `abcd`, `1234`, `4321`, `dcba`).
   - Flags passwords against a local list of common weak passwords (e.g., `password`, `12345678`, `admin`, etc.).
4. **Privacy-Preserving Leak Detection (Have I Been Pwned)**:
   - Uses HIBP API securely using **K-Anonymity**. The tool hashes the password locally via SHA-1 and sends only the *first 5 characters* of the hash. It retrieves matching suffixes and completes the search locally. Your plain password or full hash never leaves your machine!
5. **Interactive Console UI**:
   - Interactive loop with masked inputs via `getpass`.
   - Toggle to reveal the password in the final report.
   - High-fidelity visual tables, meters, and colored status panels using the `rich` library.
6. **Cryptographically Secure Generator**:
   - Generates random, highly complex, secure passwords using Python's `secrets` module.

---

## 🛠️ Installation & Setup

1. **Prerequisites**: Ensure Python 3.8+ is installed.
2. **Clone/Navigate** to the folder:
   ```bash
   cd "e:\intership task\SCT_CS_3"
   ```
3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## 🚀 Usage Guide

The tool supports both **Command-Line Interface (CLI) Arguments** and a **Masked Interactive Mode**.

### 1. Interactive Mode
Run the script without any arguments. It will securely prompt you for a password (hidden as you type) and then offer to show or mask it in the result panels:
```bash
python password_checker.py
```

### 2. Direct Argument Check
Evaluate a password directly from the command line:
```bash
python password_checker.py "MySuperSecretP@ssword123!"
```
*Note: To display the password in the output dashboard, add the `-s` or `--show` flag:*
```bash
python password_checker.py "MySuperSecretP@ssword123!" --show
```

### 3. Generate a Secure Password
Generate a cryptographically secure random password (default length: 16 characters):
```bash
python password_checker.py --generate
```
Specify a custom length:
```bash
python password_checker.py --generate --length 24
```

### 4. Offline Mode
To skip sending the 5-character SHA-1 prefix online and run completely offline:
```bash
python password_checker.py "MyPassword" --no-api
```

---

## 🛡️ Security Details (K-Anonymity)

This tool respects your privacy.
- The **Have I Been Pwned** API query uses **K-Anonymity**.
- Example of the hashing process:
  1. Password `hello` -> SHA-1: `AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D`
  2. The tool splits this hash into:
     - Prefix: `AAF4C`
     - Suffix: `61DDCC5E8A2DABEDE0F3B482CD9AEA9434D`
  3. The prefix `AAF4C` is sent to `https://api.pwnedpasswords.com/range/AAF4C`.
  4. The server returns a list of *all* breached hashes starting with `AAF4C` along with breach counts.
  5. The tool matches the suffix `61DDCC5E8A2DABEDE0F3B482CD9AEA9434D` locally.
  6. The server **never** receives your password, nor does it receive your full hash.

---

## 🧪 Testing

Run the automated test suite to verify checker functionality:
```bash
python -m unittest test_password_checker.py
```
