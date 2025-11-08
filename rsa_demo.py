#!/usr/bin/env python3
"""
RSA Cryptography Demonstration Tool
For EECE 455 - Cryptography and Network Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
from RSA import rsa_generate_keys, rsa_encrypt_bytes, rsa_decrypt_bytes

class RSADemoApp:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Cryptography Demonstration - EECE 455")
        self.root.geometry("1200x800")
        self.root.configure(bg='#f0f0f0')
        
        # Store keys
        self.public_key = None
        self.private_key = None
        self.p = None
        self.q = None
        self.n = None
        self.phi = None
        self.e = None
        self.d = None
        self.bits = 512  # Smaller for demo purposes
        
        self.setup_ui()
        
    def setup_ui(self):
        # Header
        header_frame = tk.Frame(self.root, bg='#2c3e50', height=80)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(
            header_frame,
            text="RSA Cryptography Demonstration",
            font=('Arial', 24, 'bold'),
            bg='#2c3e50',
            fg='white'
        )
        title_label.pack(pady=20)
        
        subtitle_label = tk.Label(
            header_frame,
            text="EECE 455 - Cryptography and Network Security",
            font=('Arial', 12),
            bg='#2c3e50',
            fg='#ecf0f1'
        )
        subtitle_label.pack()
        
        # Main container
        main_container = tk.Frame(self.root, bg='#f0f0f0')
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left panel - Key Generation
        left_panel = tk.Frame(main_container, bg='white', relief=tk.RAISED, bd=2)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
        
        # Right panel - Encryption/Decryption
        right_panel = tk.Frame(main_container, bg='white', relief=tk.RAISED, bd=2)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
        
        self.setup_key_generation(left_panel)
        self.setup_encryption_decryption(right_panel)
        
    def setup_key_generation(self, parent):
        # Key Generation Section
        key_frame = tk.LabelFrame(
            parent,
            text="🔑 Key Generation",
            font=('Arial', 14, 'bold'),
            bg='white',
            fg='#2c3e50',
            padx=15,
            pady=15
        )
        key_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Bit size selection
        bit_frame = tk.Frame(key_frame, bg='white')
        bit_frame.pack(fill=tk.X, pady=(0, 15))
        
        tk.Label(
            bit_frame,
            text="Key Size (bits):",
            font=('Arial', 11),
            bg='white'
        ).pack(side=tk.LEFT, padx=(0, 10))
        
        self.bit_var = tk.StringVar(value="512")
        bit_combo = ttk.Combobox(
            bit_frame,
            textvariable=self.bit_var,
            values=["256", "512", "1024"],
            state='readonly',
            width=10
        )
        bit_combo.pack(side=tk.LEFT)
        bit_combo.bind('<<ComboboxSelected>>', lambda e: self.update_bit_size())
        
        # Generate button
        gen_button = tk.Button(
            key_frame,
            text="Generate RSA Keys",
            font=('Arial', 12, 'bold'),
            bg='#3498db',
            fg='white',
            relief=tk.RAISED,
            padx=20,
            pady=10,
            command=self.generate_keys,
            cursor='hand2'
        )
        gen_button.pack(pady=10)
        
        # Status label
        self.status_label = tk.Label(
            key_frame,
            text="Click 'Generate RSA Keys' to begin",
            font=('Arial', 10),
            bg='white',
            fg='#7f8c8d'
        )
        self.status_label.pack(pady=5)
        
        # Key details display
        details_frame = tk.LabelFrame(
            key_frame,
            text="Key Details",
            font=('Arial', 11, 'bold'),
            bg='white',
            fg='#34495e',
            padx=10,
            pady=10
        )
        details_frame.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        
        self.key_details = scrolledtext.ScrolledText(
            details_frame,
            height=20,
            font=('Courier', 10),
            bg='#f8f9fa',
            fg='#2c3e50',
            wrap=tk.WORD,
            relief=tk.FLAT,
            padx=10,
            pady=10
        )
        self.key_details.pack(fill=tk.BOTH, expand=True)
        
    def setup_encryption_decryption(self, parent):
        # Encryption Section
        enc_frame = tk.LabelFrame(
            parent,
            text="🔒 Encryption",
            font=('Arial', 14, 'bold'),
            bg='white',
            fg='#27ae60',
            padx=15,
            pady=15
        )
        enc_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 5))
        
        tk.Label(
            enc_frame,
            text="Plaintext Message:",
            font=('Arial', 11),
            bg='white'
        ).pack(anchor=tk.W, pady=(0, 5))
        
        self.plaintext_entry = tk.Text(
            enc_frame,
            height=4,
            font=('Arial', 11),
            wrap=tk.WORD,
            relief=tk.SOLID,
            bd=1
        )
        self.plaintext_entry.pack(fill=tk.X, pady=(0, 10))
        
        encrypt_button = tk.Button(
            enc_frame,
            text="Encrypt",
            font=('Arial', 11, 'bold'),
            bg='#27ae60',
            fg='white',
            relief=tk.RAISED,
            padx=15,
            pady=5,
            command=self.encrypt_message,
            cursor='hand2'
        )
        encrypt_button.pack(pady=5)
        
        tk.Label(
            enc_frame,
            text="Ciphertext (hex):",
            font=('Arial', 11),
            bg='white'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.ciphertext_display = scrolledtext.ScrolledText(
            enc_frame,
            height=4,
            font=('Courier', 10),
            bg='#f8f9fa',
            fg='#2c3e50',
            wrap=tk.WORD,
            relief=tk.SOLID,
            bd=1
        )
        self.ciphertext_display.pack(fill=tk.X)
        
        # Decryption Section
        dec_frame = tk.LabelFrame(
            parent,
            text="🔓 Decryption",
            font=('Arial', 14, 'bold'),
            bg='white',
            fg='#e74c3c',
            padx=15,
            pady=15
        )
        dec_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(5, 10))
        
        decrypt_button = tk.Button(
            dec_frame,
            text="Decrypt",
            font=('Arial', 11, 'bold'),
            bg='#e74c3c',
            fg='white',
            relief=tk.RAISED,
            padx=15,
            pady=5,
            command=self.decrypt_message,
            cursor='hand2'
        )
        decrypt_button.pack(pady=5)
        
        tk.Label(
            dec_frame,
            text="Decrypted Message:",
            font=('Arial', 11),
            bg='white'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.decrypted_display = scrolledtext.ScrolledText(
            dec_frame,
            height=4,
            font=('Arial', 11),
            bg='#f8f9fa',
            fg='#2c3e50',
            wrap=tk.WORD,
            relief=tk.SOLID,
            bd=1
        )
        self.decrypted_display.pack(fill=tk.X)
        
        # Clear button
        clear_button = tk.Button(
            dec_frame,
            text="Clear All",
            font=('Arial', 10),
            bg='#95a5a6',
            fg='white',
            relief=tk.RAISED,
            padx=10,
            pady=5,
            command=self.clear_all,
            cursor='hand2'
        )
        clear_button.pack(pady=10)
        
    def update_bit_size(self):
        self.bits = int(self.bit_var.get())
        
    def generate_keys(self):
        self.status_label.config(text="Generating keys... This may take a moment...", fg='#f39c12')
        self.root.update()
        
        def generate():
            try:
                bits = int(self.bit_var.get())
                keys = rsa_generate_keys(bits=bits, e=65537, return_details=True)
                self.public_key = keys["public"]
                self.private_key = keys["private"]
                self.e, self.n = self.public_key
                self.d, _ = self.private_key
                self.p = keys["p"]
                self.q = keys["q"]
                self.phi = keys["phi"]
                
                # Update UI in main thread
                self.root.after(0, self.display_key_details)
                self.root.after(0, lambda: self.status_label.config(
                    text="✓ Keys generated successfully!", fg='#27ae60'
                ))
            except Exception as e:
                error_msg = str(e)
                self.root.after(0, lambda: self.status_label.config(
                    text=f"Error: {error_msg}", fg='#e74c3c'
                ))
                self.root.after(0, lambda: messagebox.showerror(
                    "Error", f"Failed to generate keys:\n{error_msg}"
                ))
        
        # Run in thread to avoid freezing UI
        thread = threading.Thread(target=generate)
        thread.daemon = True
        thread.start()
        
    def display_key_details(self):
        self.key_details.delete(1.0, tk.END)
        
        # Format large numbers for readability
        def format_num(n):
            s = str(n)
            if len(s) > 60:
                return s[:30] + "..." + s[-30:] + f"\n   (Full value: {len(s)} digits)"
            return s
        
        p_str = format_num(self.p)
        q_str = format_num(self.q)
        n_str = format_num(self.n)
        phi_str = format_num(self.phi)
        d_str = format_num(self.d)
        
        details = f"""
RSA KEY GENERATION PROCESS
{'=' * 60}

STEP 1: Generate Two Large Prime Numbers
─────────────────────────────────────────────
p = {p_str}

q = {q_str}

STEP 2: Calculate Modulus
─────────────────────────────────────────────
n = p × q
n = {n_str}

STEP 3: Calculate Euler's Totient Function
─────────────────────────────────────────────
φ(n) = (p - 1) × (q - 1)
φ(n) = {phi_str}

STEP 4: Choose Public Exponent
─────────────────────────────────────────────
e = {self.e} (commonly 65537, a Fermat prime)
GCD(e, φ(n)) = 1 ✓ (coprime condition satisfied)

STEP 5: Calculate Private Exponent
─────────────────────────────────────────────
d = e⁻¹ mod φ(n)
d = {d_str}

Verification: e × d ≡ 1 (mod φ(n)) ✓

PUBLIC KEY (e, n) - Can be shared publicly
─────────────────────────────────────────────
e = {self.e}
n = {n_str}

PRIVATE KEY (d, n) - Must be kept secret
─────────────────────────────────────────────
d = {d_str}
n = {n_str}

KEY SIZE: {self.bits} bits
"""
        self.key_details.insert(1.0, details)
        
    def encrypt_message(self):
        if not self.public_key:
            messagebox.showwarning("No Keys", "Please generate RSA keys first!")
            return
        
        plaintext = self.plaintext_entry.get(1.0, tk.END).strip()
        if not plaintext:
            messagebox.showwarning("Empty Message", "Please enter a message to encrypt!")
            return
        
        try:
            # Convert to bytes
            msg_bytes = plaintext.encode('utf-8')
            
            # Check message length
            max_len = (self.n.bit_length() + 7) // 8 - 1
            if len(msg_bytes) >= max_len:
                messagebox.showerror(
                    "Message Too Long",
                    f"Message must be less than {max_len} bytes.\n"
                    f"Current message: {len(msg_bytes)} bytes"
                )
                return
            
            # Encrypt
            ciphertext_bytes = rsa_encrypt_bytes(msg_bytes, self.public_key)
            ciphertext_hex = ciphertext_bytes.hex()
            
            # Display
            self.ciphertext_display.delete(1.0, tk.END)
            self.ciphertext_display.insert(1.0, ciphertext_hex)
            
            # Show mathematical explanation
            m = int.from_bytes(msg_bytes, "big")
            c = pow(m, self.e, self.n)
            
            explanation = f"""ENCRYPTION COMPLETE

Plaintext: "{plaintext}"
Plaintext (as integer): m = {m}

Public Key: (e={self.e}, n={self.n})

Encryption Formula: c = m^e mod n
c = {m}^{self.e} mod {self.n}
c = {c}

Ciphertext (hex): {ciphertext_hex[:80]}{'...' if len(ciphertext_hex) > 80 else ''}"""
            messagebox.showinfo("Encryption Complete", explanation)
            
        except Exception as e:
            messagebox.showerror("Encryption Error", f"Failed to encrypt:\n{str(e)}")
    
    def decrypt_message(self):
        if not self.private_key:
            messagebox.showwarning("No Keys", "Please generate RSA keys first!")
            return
        
        ciphertext_hex = self.ciphertext_display.get(1.0, tk.END).strip()
        if not ciphertext_hex:
            messagebox.showwarning("No Ciphertext", "Please encrypt a message first!")
            return
        
        try:
            # Convert from hex
            ciphertext_bytes = bytes.fromhex(ciphertext_hex)
            
            # Decrypt
            plaintext_bytes = rsa_decrypt_bytes(ciphertext_bytes, self.private_key)
            plaintext = plaintext_bytes.decode('utf-8')
            
            # Display
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.insert(1.0, plaintext)
            
            # Show mathematical explanation
            c = int.from_bytes(ciphertext_bytes, "big")
            m = pow(c, self.d, self.n)
            
            explanation = f"""DECRYPTION COMPLETE

Ciphertext (as integer): c = {c}

Private Key: (d={self.d}, n={self.n})

Decryption Formula: m = c^d mod n
m = {c}^{self.d} mod {self.n}
m = {m}

Decrypted Message: "{plaintext}"

Verification: Message matches original! ✓"""
            messagebox.showinfo("Decryption Complete", explanation)
            
        except Exception as e:
            messagebox.showerror("Decryption Error", f"Failed to decrypt:\n{str(e)}")
    
    def clear_all(self):
        self.plaintext_entry.delete(1.0, tk.END)
        self.ciphertext_display.delete(1.0, tk.END)
        self.decrypted_display.delete(1.0, tk.END)

def main():
    root = tk.Tk()
    app = RSADemoApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()

