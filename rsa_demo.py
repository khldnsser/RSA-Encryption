#!/usr/bin/env python3
"""
Multi-User RSA Cryptography Demonstration Tool
For EECE 455 - Cryptography and Network Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, Toplevel
import threading
import requests
from RSA import oaep_encrypt_bytes, oaep_decrypt_bytes, oaep_max_msg_len, oaep_encrypt_long, oaep_decrypt_long

# Backend API URL
API_URL = "http://localhost:5001/api"

class LoginWindow:
    def __init__(self, root, on_login_success):
        self.root = root
        self.on_login_success = on_login_success
        self.root.title("RSA Application - Login")
        self.root.geometry("500x600")
        self.root.configure(bg='#2c3e50')
        
        # Create instance-specific session
        self.session = requests.Session()
        
        self.setup_ui()
        
    def setup_ui(self):
        # Header
        header_frame = tk.Frame(self.root, bg='#34495e', height=100)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(
            header_frame,
            text="RSA Cryptography",
            font=('Arial', 28, 'bold'),
            bg='#34495e',
            fg='black'
        )
        title_label.pack(pady=15)
        
        subtitle_label = tk.Label(
            header_frame,
            text="EECE 455 - Multi-User Application",
            font=('Arial', 12),
            bg='#34495e',
            fg='#ecf0f1'
        )
        subtitle_label.pack()
        
        # Main container
        main_frame = tk.Frame(self.root, bg='#2c3e50')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=40, pady=40)
        
        # Tab control for Login/Signup
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Login tab
        login_frame = tk.Frame(self.notebook, bg='white', padx=30, pady=30)
        self.notebook.add(login_frame, text="Login")
        self.setup_login_tab(login_frame)
        
        # Signup tab
        signup_frame = tk.Frame(self.notebook, bg='white', padx=30, pady=30)
        self.notebook.add(signup_frame, text="Sign Up")
        self.setup_signup_tab(signup_frame)
        
    def setup_login_tab(self, parent):
        tk.Label(
            parent,
            text="Welcome Back!",
            font=('Arial', 18, 'bold'),
            bg='white',
            fg='#2c3e50'
        ).pack(pady=(0, 30))
        
        # Username
        tk.Label(
            parent,
            text="Username (Email):",
            font=('Arial', 11),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.login_username = tk.Entry(
            parent,
            font=('Arial', 11),
            relief=tk.SOLID,
            bd=1
        )
        self.login_username.pack(fill=tk.X, pady=(0, 15))
        
        # Password
        tk.Label(
            parent,
            text="Password:",
            font=('Arial', 11),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.login_password = tk.Entry(
            parent,
            font=('Arial', 11),
            show='*',
            relief=tk.SOLID,
            bd=1
        )
        self.login_password.pack(fill=tk.X, pady=(0, 25))
        self.login_password.bind('<Return>', lambda e: self.do_login())
        
        # Login button
        login_btn = tk.Button(
            parent,
            text="Login",
            font=('Arial', 12, 'bold'),
            bg='#3498db',
            fg='black',
            relief=tk.RAISED,
            padx=20,
            pady=10,
            command=self.do_login,
            cursor='hand2'
        )
        login_btn.pack(pady=10)
        
        # Status label
        self.login_status = tk.Label(
            parent,
            text="",
            font=('Arial', 10),
            bg='white',
            fg='black'
        )
        self.login_status.pack(pady=10)
        
    def setup_signup_tab(self, parent):
        tk.Label(
            parent,
            text="Create Account",
            font=('Arial', 18, 'bold'),
            bg='white',
            fg='#2c3e50'
        ).pack(pady=(0, 30))
        
        # Full Name
        tk.Label(
            parent,
            text="Full Name:",
            font=('Arial', 11),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.signup_fullname = tk.Entry(
            parent,
            font=('Arial', 11),
            relief=tk.SOLID,
            bd=1
        )
        self.signup_fullname.pack(fill=tk.X, pady=(0, 15))
        
        # Username
        tk.Label(
            parent,
            text="Username (Email):",
            font=('Arial', 11),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.signup_username = tk.Entry(
            parent,
            font=('Arial', 11),
            relief=tk.SOLID,
            bd=1
        )
        self.signup_username.pack(fill=tk.X, pady=(0, 15))
        
        # Password
        tk.Label(
            parent,
            text="Password:",
            font=('Arial', 11),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        self.signup_password = tk.Entry(
            parent,
            font=('Arial', 11),
            show='*',
            relief=tk.SOLID,
            bd=1
        )
        self.signup_password.pack(fill=tk.X, pady=(0, 25))
        self.signup_password.bind('<Return>', lambda e: self.do_signup())
        
        # Signup button
        signup_btn = tk.Button(
            parent,
            text="Sign Up",
            font=('Arial', 12, 'bold'),
            bg='#27ae60',
            fg='black',
            relief=tk.RAISED,
            padx=20,
            pady=10,
            command=self.do_signup,
            cursor='hand2'
        )
        signup_btn.pack(pady=10)
        
        # Status label
        self.signup_status = tk.Label(
            parent,
            text="",
            font=('Arial', 10),
            bg='white',
            fg='black'
        )
        self.signup_status.pack(pady=10)
        
    def do_login(self):
        username = self.login_username.get().strip()
        password = self.login_password.get()
        
        if not username or not password:
            self.login_status.config(text="Please enter username and password", fg='black')
            return
        
        try:
            response = self.session.post(
                f"{API_URL}/login",
                json={"username": username, "password": password}
            )
            
            if response.status_code == 200:
                data = response.json()
                self.on_login_success(username, data.get('full_name', ''), self.session)
            else:
                error = response.json().get('error', 'Login failed')
                self.login_status.config(text=error, fg='black')
        except requests.exceptions.ConnectionError:
            messagebox.showerror(
                "Connection Error",
                "Cannot connect to backend server.\nMake sure the backend is running:\n\npython3 backend.py"
            )
        except Exception as e:
            self.login_status.config(text=f"Error: {str(e)}", fg='black')
    
    def do_signup(self):
        full_name = self.signup_fullname.get().strip()
        username = self.signup_username.get().strip()
        password = self.signup_password.get()
        
        if not all([full_name, username, password]):
            self.signup_status.config(text="Please fill all fields", fg='black')
            return
        
        try:
            response = self.session.post(
                f"{API_URL}/signup",
                json={
                    "username": username,
                    "password": password,
                    "full_name": full_name
                },
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code == 201:
                self.signup_status.config(text="Account created! Please login.", fg='black')
                self.notebook.select(0)  # Switch to login tab
                self.login_username.delete(0, tk.END)
                self.login_username.insert(0, username)
                self.login_password.focus()
            else:
                try:
                    error = response.json().get('error', 'Signup failed')
                except:
                    error = f"Signup failed (Status: {response.status_code})"
                self.signup_status.config(text=error, fg='black')
        except requests.exceptions.ConnectionError:
            messagebox.showerror(
                "Connection Error",
                "Cannot connect to backend server.\nMake sure the backend is running:\n\npython3 backend.py"
            )
        except requests.exceptions.JSONDecodeError as e:
            messagebox.showerror(
                "Server Error",
                f"Backend returned invalid response.\nPlease check if the backend is running properly.\n\nError: {str(e)}"
            )
        except Exception as e:
            self.signup_status.config(text=f"Error: {str(e)}", fg='black')


class RSADemoApp:
    def __init__(self, root, username, full_name, session):
        self.root = root
        self.username = username
        self.full_name = full_name
        self.session = session  # Store instance session
        self.root.title(f"RSA Cryptography - {full_name}")
        self.root.geometry("1400x900")
        self.root.configure(bg='#f0f0f0')
        
        # Store keys
        self.public_key = None
        self.private_key = None
        self.key_details = None
        self.bits = 512
        
        self.setup_ui()
        self.load_existing_keys()
        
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
            fg='black'
        )
        title_label.pack(side=tk.LEFT, padx=20, pady=20)
        
        # Right side container for user info and logout
        right_container = tk.Frame(header_frame, bg='#2c3e50')
        right_container.pack(side=tk.RIGHT, padx=20)
        
        user_label = tk.Label(
            right_container,
            text=f"Logged in as: {self.full_name}",
            font=('Arial', 12),
            bg='#2c3e50',
            fg='#ecf0f1'
        )
        user_label.pack(pady=(10, 5))
        
        logout_btn = tk.Button(
            right_container,
            text="🚪 Logout",
            font=('Arial', 10),
            bg='#e74c3c',
            fg='black',
            relief=tk.RAISED,
            padx=10,
            pady=3,
            command=self.logout,
            cursor='hand2'
        )
        logout_btn.pack()
        
        # Main container
        main_container = tk.Frame(self.root, bg='#f0f0f0')
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left panel - Key Management
        left_panel = tk.Frame(main_container, bg='white', relief=tk.RAISED, bd=2)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
        
        # Right panel - Encryption/Decryption
        right_panel = tk.Frame(main_container, bg='white', relief=tk.RAISED, bd=2)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
        
        self.setup_key_management(left_panel)
        self.setup_encryption_decryption(right_panel)
        
    def setup_key_management(self, parent):
        # Key Management Section
        key_frame = tk.LabelFrame(
            parent,
            text="🔑 Key Management",
            font=('Arial', 14, 'bold'),
            bg='white',
            fg='#2c3e50',
            padx=15,
            pady=15
        )
        key_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Bit size selection
        bit_frame = tk.Frame(key_frame, bg='white')
        bit_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(
            bit_frame,
            text="Key Size (bits):",
            font=('Arial', 11),
            bg='white'
        ).pack(side=tk.LEFT, padx=(0, 10))
        
        self.bit_var = tk.StringVar(value="1024")
        bit_combo = ttk.Combobox(
            bit_frame,
            textvariable=self.bit_var,
            values=["1024", "2048"],  # OAEP-SHA256
            state='readonly',
            width=10
        )

        bit_combo.pack(side=tk.LEFT)
        
        # Generate button
        gen_button = tk.Button(
            key_frame,
            text="Generate My RSA Keys",
            font=('Arial', 12, 'bold'),
            bg='#3498db',
            fg='black',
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
            text="",
            font=('Arial', 10),
            bg='white',
            fg='black'
        )
        self.status_label.pack(pady=5)
        
        # Keys display frame
        keys_display_frame = tk.LabelFrame(
            key_frame,
            text="My Keys",
            font=('Arial', 11, 'bold'),
            bg='white',
            fg='#34495e',
            padx=10,
            pady=10
        )
        keys_display_frame.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        
        # Public Key Section
        tk.Label(
            keys_display_frame,
            text="Public Key:",
            font=('Arial', 10, 'bold'),
            bg='white',
            fg='#27ae60'
        ).pack(anchor=tk.W, pady=(0, 5))
        
        # Public e
        pub_e_frame = tk.Frame(keys_display_frame, bg='white')
        pub_e_frame.pack(fill=tk.X, pady=(0, 3))
        
        tk.Label(
            pub_e_frame,
            text="e =",
            font=('Courier', 9),
            bg='black',
            width=4
        ).pack(side=tk.LEFT)
        
        self.public_e_display = tk.Entry(
            pub_e_frame,
            font=('Courier', 9),
            bg='#f8f9fa',
            fg='#27ae60',
            relief=tk.SOLID,
            bd=1,
            state='readonly'
        )
        self.public_e_display.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        tk.Button(
            pub_e_frame,
            text="📋",
            font=('Arial', 9),
            bg='#27ae60',
            fg='black',
            relief=tk.FLAT,
            padx=5,
            pady=0,
            command=self.copy_public_e,
            cursor='hand2'
        ).pack(side=tk.RIGHT)
        
        # Public n
        pub_n_frame = tk.Frame(keys_display_frame, bg='white')
        pub_n_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(
            pub_n_frame,
            text="n =",
            font=('Courier', 9),
            bg='black',
            width=4
        ).pack(side=tk.LEFT)
        
        self.public_n_display = tk.Entry(
            pub_n_frame,
            font=('Courier', 9),
            bg='#f8f9fa',
            fg='#27ae60',
            relief=tk.SOLID,
            bd=1,
            state='readonly'
        )
        self.public_n_display.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        tk.Button(
            pub_n_frame,
            text="📋",
            font=('Arial', 9),
            bg='#27ae60',
            fg='black',
            relief=tk.FLAT,
            padx=5,
            pady=0,
            command=self.copy_public_n,
            cursor='hand2'
        ).pack(side=tk.RIGHT)
        
        # Private Key Section
        tk.Label(
            keys_display_frame,
            text="Private Key:",
            font=('Arial', 10, 'bold'),
            bg='white',
            fg='#e74c3c'
        ).pack(anchor=tk.W, pady=(10, 5))
        
        # Private d
        priv_d_frame = tk.Frame(keys_display_frame, bg='white')
        priv_d_frame.pack(fill=tk.X, pady=(0, 3))
        
        tk.Label(
            priv_d_frame,
            text="d =",
            font=('Courier', 9),
            bg='black',
            width=4
        ).pack(side=tk.LEFT)
        
        self.private_d_display = tk.Entry(
            priv_d_frame,
            font=('Courier', 9),
            bg='#f8f9fa',
            fg='#e74c3c',
            relief=tk.SOLID,
            bd=1,
            state='readonly'
        )
        self.private_d_display.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        tk.Button(
            priv_d_frame,
            text="📋",
            font=('Arial', 9),
            bg='#e74c3c',
            fg='black',
            relief=tk.FLAT,
            padx=5,
            pady=0,
            command=self.copy_private_d,
            cursor='hand2'
        ).pack(side=tk.RIGHT)
        
        # Private n
        priv_n_frame = tk.Frame(keys_display_frame, bg='white')
        priv_n_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(
            priv_n_frame,
            text="n =",
            font=('Courier', 9),
            bg='black',
            width=4
        ).pack(side=tk.LEFT)
        
        self.private_n_display = tk.Entry(
            priv_n_frame,
            font=('Courier', 9),
            bg='#f8f9fa',
            fg='#e74c3c',
            relief=tk.SOLID,
            bd=1,
            state='readonly'
        )
        self.private_n_display.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        tk.Button(
            priv_n_frame,
            text="📋",
            font=('Arial', 9),
            bg='#e74c3c',
            fg='black',
            relief=tk.FLAT,
            padx=5,
            pady=0,
            command=self.copy_private_n,
            cursor='hand2'
        ).pack(side=tk.RIGHT)
        
        # Buttons frame
        buttons_frame = tk.Frame(keys_display_frame, bg='white')
        buttons_frame.pack(fill=tk.X, pady=(10, 0))
        
        # Key Details button
        details_btn = tk.Button(
            buttons_frame,
            text="🔍 View Key Details",
            font=('Arial', 10),
            bg='#9b59b6',
            fg='black',
            relief=tk.RAISED,
            padx=10,
            pady=5,
            command=self.show_key_details,
            cursor='hand2'
        )
        details_btn.pack(side=tk.LEFT, padx=(0, 5))
        
        # Public Keys Hub button
        hub_btn = tk.Button(
            buttons_frame,
            text="👥 View All Public Keys",
            font=('Arial', 10),
            bg='#f39c12',
            fg='black',
            relief=tk.RAISED,
            padx=10,
            pady=5,
            command=self.show_public_keys_hub,
            cursor='hand2'
        )
        hub_btn.pack(side=tk.LEFT)
        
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
            height=3,
            font=('Arial', 11),
            wrap=tk.WORD,
            relief=tk.SOLID,
            bd=1
        )
        self.plaintext_entry.pack(fill=tk.X, pady=(0, 10))
        
        # Custom key option
        custom_enc_frame = tk.LabelFrame(
            enc_frame,
            text="Use Public Key",
            font=('Arial', 9),
            bg='white',
            fg='#7f8c8d',
            padx=10,
            pady=5
        )
        custom_enc_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(
            custom_enc_frame,
            text="e:",
            font=('Arial', 9),
            bg='black'
        ).pack(side=tk.LEFT, padx=(0, 5))
        
        self.custom_e = tk.Entry(
            custom_enc_frame,
            font=('Arial', 9),
            width=15,
            relief=tk.SOLID,
            bd=1
        )
        self.custom_e.pack(side=tk.LEFT, padx=(0, 10))
        
        tk.Label(
            custom_enc_frame,
            text="n:",
            font=('Arial', 9),
            bg='black'
        ).pack(side=tk.LEFT, padx=(0, 5))
        
        self.custom_n_enc = tk.Entry(
            custom_enc_frame,
            font=('Arial', 9),
            width=30,
            relief=tk.SOLID,
            bd=1
        )
        self.custom_n_enc.pack(side=tk.LEFT)
        
        encrypt_button = tk.Button(
            enc_frame,
            text="Encrypt",
            font=('Arial', 11, 'bold'),
            bg='#27ae60',
            fg='black',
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
            height=3,
            font=('Courier', 9),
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
        
        # Ciphertext input
        tk.Label(
            dec_frame,
            text="Ciphertext (hex):",
            font=('Arial', 11),
            bg='white'
        ).pack(anchor=tk.W, pady=(0, 5))
        
        self.ciphertext_input = tk.Text(
            dec_frame,
            height=3,
            font=('Courier', 9),
            wrap=tk.WORD,
            relief=tk.SOLID,
            bd=1
        )
        self.ciphertext_input.pack(fill=tk.X, pady=(0, 10))
        
        # Private key input (mandatory)
        custom_dec_frame = tk.LabelFrame(
            dec_frame,
            text="Use Private Key",
            font=('Arial', 9),
            bg='white',
            fg='#7f8c8d',
            padx=10,
            pady=5
        )
        custom_dec_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(
            custom_dec_frame,
            text="d:",
            font=('Arial', 9),
            bg='black'
        ).pack(side=tk.LEFT, padx=(0, 5))
        
        self.custom_d = tk.Entry(
            custom_dec_frame,
            font=('Arial', 9),
            width=15,
            relief=tk.SOLID,
            bd=1
        )
        self.custom_d.pack(side=tk.LEFT, padx=(0, 10))
        
        tk.Label(
            custom_dec_frame,
            text="n:",
            font=('Arial', 9),
            bg='black'
        ).pack(side=tk.LEFT, padx=(0, 5))
        
        self.custom_n_dec = tk.Entry(
            custom_dec_frame,
            font=('Arial', 9),
            width=30,
            relief=tk.SOLID,
            bd=1
        )
        self.custom_n_dec.pack(side=tk.LEFT)
        
        decrypt_button = tk.Button(
            dec_frame,
            text="Decrypt",
            font=('Arial', 11, 'bold'),
            bg='#e74c3c',
            fg='black',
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
            height=3,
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
            fg='black',
            relief=tk.RAISED,
            padx=10,
            pady=5,
            command=self.clear_all,
            cursor='hand2'
        )
        clear_button.pack(pady=10)
    
    def load_existing_keys(self):
        """Load user's existing keys from backend if they exist"""
        try:
            response = self.session.get(f"{API_URL}/my-keys")
            if response.status_code == 200:
                data = response.json()
                pub = data['public_key']
                priv = data['private_key']
                
                self.public_key = (pub['e'], pub['n'])
                self.private_key = (priv['d'], priv['n'])
                
                self.display_keys()
                self.status_label.config(text="✓ Keys loaded", fg='black')
            else:
                self.status_label.config(text="No keys found. Generate new keys.", fg='black')
        except Exception as e:
            self.status_label.config(text="Click 'Generate My RSA Keys' to begin", fg='black')
    
    def generate_keys(self):
        self.status_label.config(text="Generating keys... Please wait...", fg='black')
        self.root.update()
        
        def generate():
            try:
                bits = int(self.bit_var.get())
                response = self.session.post(
                    f"{API_URL}/generate-keys",
                    json={"bits": bits}
                )
                
                if response.status_code == 200:
                    data = response.json()
                    pub = data['public_key']
                    priv = data['private_key']
                    
                    self.public_key = (pub['e'], pub['n'])
                    self.private_key = (priv['d'], priv['n'])
                    self.key_details = data['details']
                    
                    self.root.after(0, self.display_keys)
                    self.root.after(0, lambda: self.status_label.config(
                        text="✓ Keys generated and saved!", fg='black'
                    ))
                else:
                    error = response.json().get('error', 'Failed to generate keys')
                    self.root.after(0, lambda: self.status_label.config(
                        text=f"Error: {error}", fg='black'
                    ))
            except Exception as e:
                self.root.after(0, lambda: self.status_label.config(
                    text=f"Error: {str(e)}", fg='black'
                ))
        
        thread = threading.Thread(target=generate)
        thread.daemon = True
        thread.start()
    
    def display_keys(self):
        """Display public and private keys in individual fields"""
        if self.public_key:
            e, n = self.public_key
            self.public_e_display.config(state='normal')
            self.public_e_display.delete(0, tk.END)
            self.public_e_display.insert(0, str(e))
            self.public_e_display.config(state='readonly')
            
            self.public_n_display.config(state='normal')
            self.public_n_display.delete(0, tk.END)
            self.public_n_display.insert(0, str(n))
            self.public_n_display.config(state='readonly')
        
        if self.private_key:
            d, n = self.private_key
            self.private_d_display.config(state='normal')
            self.private_d_display.delete(0, tk.END)
            self.private_d_display.insert(0, str(d))
            self.private_d_display.config(state='readonly')
            
            self.private_n_display.config(state='normal')
            self.private_n_display.delete(0, tk.END)
            self.private_n_display.insert(0, str(n))
            self.private_n_display.config(state='readonly')
    
    def copy_public_e(self):
        if self.public_key:
            e, _ = self.public_key
            self.root.clipboard_clear()
            self.root.clipboard_append(str(e))
            messagebox.showinfo("Copied", "Public exponent 'e' copied to clipboard!")
    
    def copy_public_n(self):
        if self.public_key:
            _, n = self.public_key
            self.root.clipboard_clear()
            self.root.clipboard_append(str(n))
            messagebox.showinfo("Copied", "Modulus 'n' copied to clipboard!")
    
    def copy_private_d(self):
        if self.private_key:
            d, _ = self.private_key
            self.root.clipboard_clear()
            self.root.clipboard_append(str(d))
            messagebox.showinfo("Copied", "Private exponent 'd' copied to clipboard!")
    
    def copy_private_n(self):
        if self.private_key:
            _, n = self.private_key
            self.root.clipboard_clear()
            self.root.clipboard_append(str(n))
            messagebox.showinfo("Copied", "Modulus 'n' copied to clipboard!")
    
    def show_key_details(self):
        """Show detailed key generation information in a popup"""
        if not self.key_details:
            messagebox.showwarning("No Details", "Generate keys first to see details!")
            return
        
        details_window = Toplevel(self.root)
        details_window.title("RSA Key Generation Details")
        details_window.geometry("700x600")
        details_window.configure(bg='white')
        
        # Header
        header = tk.Label(
            details_window,
            text="RSA Key Generation Process",
            font=('Arial', 16, 'bold'),
            bg='#2c3e50',
            fg='black',
            pady=15
        )
        header.pack(fill=tk.X)
        
        # Details text
        details_text = scrolledtext.ScrolledText(
            details_window,
            font=('Courier', 10),
            bg='#f8f9fa',
            fg='#2c3e50',
            wrap=tk.WORD,
            padx=15,
            pady=15
        )
        details_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        def format_num(n):
            s = str(n)
            if len(s) > 60:
                return s[:30] + "..." + s[-30:] + f"\n   ({len(s)} digits)"
            return s
        
        p_str = format_num(self.key_details['p'])
        q_str = format_num(self.key_details['q'])
        e, n = self.public_key
        d, _ = self.private_key
        phi_str = format_num(self.key_details['phi'])
        n_str = format_num(n)
        d_str = format_num(d)
        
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
e = {e} (commonly 65537, a Fermat prime)
GCD(e, φ(n)) = 1 ✓ (coprime condition satisfied)

STEP 5: Calculate Private Exponent
─────────────────────────────────────────────
d = e⁻¹ mod φ(n)
d = {d_str}

Verification: e × d ≡ 1 (mod φ(n)) ✓

PUBLIC KEY (e, n) - Can be shared publicly
─────────────────────────────────────────────
e = {e}
n = {n_str}

PRIVATE KEY (d, n) - Must be kept secret
─────────────────────────────────────────────
d = {d_str}
n = {n_str}

KEY SIZE: {self.key_details['bits']} bits
"""
        details_text.insert(1.0, details)
        details_text.config(state=tk.DISABLED)
    
    def show_public_keys_hub(self):
        """Show all users' public keys"""
        try:
            response = self.session.get(f"{API_URL}/public-keys")
            if response.status_code != 200:
                messagebox.showerror("Error", "Failed to fetch public keys")
                return
            
            data = response.json()
            public_keys = data['public_keys']
            
            hub_window = Toplevel(self.root)
            hub_window.title("Public Keys Hub")
            hub_window.geometry("800x600")
            hub_window.configure(bg='white')
            
            # Header
            header = tk.Label(
                hub_window,
                text="👥 Public Keys Hub - All Users",
                font=('Arial', 16, 'bold'),
                bg='#f39c12',
                fg='black',
                pady=15
            )
            header.pack(fill=tk.X)
            
            # Scrollable frame
            canvas = tk.Canvas(hub_window, bg='white')
            scrollbar = ttk.Scrollbar(hub_window, orient="vertical", command=canvas.yview)
            scrollable_frame = tk.Frame(canvas, bg='white')
            
            scrollable_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )
            
            canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)
            
            canvas.pack(side="left", fill="both", expand=True, padx=10, pady=10)
            scrollbar.pack(side="right", fill="y")
            
            if not public_keys:
                tk.Label(
                    scrollable_frame,
                    text="No public keys available yet.",
                    font=('Arial', 12),
                    bg='white',
                    fg='black'
                ).pack(pady=20)
            else:
                for user_data in public_keys:
                    user_frame = tk.LabelFrame(
                        scrollable_frame,
                        text=f"{user_data['full_name']} ({user_data['username']})",
                        font=('Arial', 11, 'bold'),
                        bg='white',
                        fg='#2c3e50',
                        padx=15,
                        pady=10
                    )
                    user_frame.pack(fill=tk.X, padx=10, pady=5)
                    
                    pub_key = user_data['public_key']
                    
                    # Public e
                    e_frame = tk.Frame(user_frame, bg='white')
                    e_frame.pack(fill=tk.X, pady=(0, 3))
                    
                    tk.Label(
                        e_frame,
                        text="e =",
                        font=('Courier', 9),
                        bg='white',
                        width=4
                    ).pack(side=tk.LEFT)
                    
                    e_entry = tk.Entry(
                        e_frame,
                        font=('Courier', 9),
                        bg='#f8f9fa',
                        fg='#27ae60',
                        relief=tk.SOLID,
                        bd=1
                    )
                    e_entry.insert(0, str(pub_key['e']))
                    e_entry.config(state='readonly')
                    e_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
                    
                    tk.Button(
                        e_frame,
                        text="📋",
                        font=('Arial', 9),
                        bg='#27ae60',
                        fg='black',
                        relief=tk.FLAT,
                        padx=5,
                        pady=0,
                        command=lambda e=pub_key['e']: self.copy_value(e, "Public exponent 'e'"),
                        cursor='hand2'
                    ).pack(side=tk.RIGHT)
                    
                    # Public n
                    n_frame = tk.Frame(user_frame, bg='white')
                    n_frame.pack(fill=tk.X, pady=(0, 5))
                    
                    tk.Label(
                        n_frame,
                        text="n =",
                        font=('Courier', 9),
                        bg='white',
                        width=4
                    ).pack(side=tk.LEFT)
                    
                    n_entry = tk.Entry(
                        n_frame,
                        font=('Courier', 9),
                        bg='#f8f9fa',
                        fg='#27ae60',
                        relief=tk.SOLID,
                        bd=1
                    )
                    n_entry.insert(0, str(pub_key['n']))
                    n_entry.config(state='readonly')
                    n_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
                    
                    tk.Button(
                        n_frame,
                        text="📋",
                        font=('Arial', 9),
                        bg='#27ae60',
                        fg='black',
                        relief=tk.FLAT,
                        padx=5,
                        pady=0,
                        command=lambda n=pub_key['n']: self.copy_value(n, "Modulus 'n'"),
                        cursor='hand2'
                    ).pack(side=tk.RIGHT)
                    
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load public keys:\n{str(e)}")
    
    def copy_value(self, value, label):
        """Generic method to copy a value to clipboard"""
        self.root.clipboard_clear()
        self.root.clipboard_append(str(value))
        messagebox.showinfo("Copied", f"{label} copied to clipboard!")
    
    def encrypt_message(self):
        plaintext = self.plaintext_entry.get(1.0, tk.END).strip()
        if not plaintext:
            messagebox.showwarning("Empty Message", "Please enter a message to encrypt!")
            return

        # Get public key from input fields (mandatory)
        custom_e_str = self.custom_e.get().strip()
        custom_n_str = self.custom_n_enc.get().strip()

        if not custom_e_str or not custom_n_str:
            messagebox.showwarning("Missing Key", "Please enter both e and n values for the public key!")
            return

        try:
            e = int(custom_e_str)
            n = int(custom_n_str)
            pub_key = (e, n)
        except ValueError:
            messagebox.showerror("Invalid Key", "Key values must be integers!")
            return

        try:
            msg_bytes = plaintext.encode("utf-8")

            # OAEP max per-block length: k - 2*hLen - 2
            max_len = oaep_max_msg_len(n)
            if len(msg_bytes) > max_len:
                # Optional: inform the user that chunking will occur
                messagebox.showinfo(
                    "Long Message",
                    f"Message is {len(msg_bytes)} bytes; it will be split into "
                    f"chunks of at most {max_len} bytes, and each chunk will be "
                    "encrypted separately with RSA-OAEP."
                )

            # Encrypt with RSA-OAEP + automatic chunking
            ciphertext_bytes = oaep_encrypt_long(msg_bytes, pub_key)
            ciphertext_hex = ciphertext_bytes.hex()


            # Display
            self.ciphertext_display.delete(1.0, tk.END)
            self.ciphertext_display.insert(1.0, ciphertext_hex)

            messagebox.showinfo("Encryption Complete", "Message encrypted successfully (RSA-OAEP)!")
        except Exception as e:
            messagebox.showerror("Encryption Error", f"Failed to encrypt:\n{str(e)}")

    
    def decrypt_message(self):
        ciphertext_hex = self.ciphertext_input.get(1.0, tk.END).strip()
        if not ciphertext_hex:
            messagebox.showwarning("No Ciphertext", "Please enter ciphertext to decrypt!")
            return

        # Get private key from input fields (mandatory)
        custom_d_str = self.custom_d.get().strip()
        custom_n_str = self.custom_n_dec.get().strip()

        if not custom_d_str or not custom_n_str:
            messagebox.showwarning("Missing Key", "Please enter both d and n values for the private key!")
            return

        try:
            d = int(custom_d_str)
            n = int(custom_n_str)
            priv_key = (d, n)
        except ValueError:
            messagebox.showerror("Invalid Key", "Key values must be integers!")
            return

                # 1) Convert from hex separately so we can give a clear error if it's not valid hex
        try:
            ciphertext_bytes = bytes.fromhex(ciphertext_hex)
        except ValueError:
            messagebox.showerror(
                "Invalid Ciphertext",
                "Ciphertext must be valid hexadecimal characters (0-9, a-f)."
            )
            return

        # 2) Try OAEP decryption
        try:
            # If you implemented chunking, use oaep_decrypt_long here:
            plaintext_bytes = oaep_decrypt_long(ciphertext_bytes, priv_key)

            # Try UTF-8 decode
            try:
                plaintext = plaintext_bytes.decode("utf-8")
            except UnicodeDecodeError:
                # Decryption succeeded mathematically but the bytes aren't valid UTF-8
                plaintext = (
                    "[Garbled - Wrong Key Used or Invalid OAEP]\n"
                    f"Raw bytes (hex): {plaintext_bytes.hex()}"
                )

            # Display in text box
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.insert(1.0, plaintext)

            # Pop-up message
            if plaintext.startswith("[Garbled"):
                messagebox.showwarning(
                    "Decryption Complete",
                    "Decryption produced garbled output.\n"
                    "This likely means the wrong key was used or the ciphertext is invalid."
                )
            else:
                messagebox.showinfo(
                    "Decryption Complete",
                    "Message decrypted successfully (RSA-OAEP)!"
                )

        # 3) OAEP / RSA structural errors (wrong key, corrupted ciphertext, wrong length, 0x00 / 0x01 errors...)
        except ValueError as e:
            # Treat OAEP structural failures as 'garbled'
            garbled_msg = (
                "[Garbled - OAEP Decoding Failed]\n"
                "This usually means the ciphertext is invalid or the wrong key was used.\n\n"
                f"Details: {str(e)}"
            )
            self.decrypted_display.delete(1.0, tk.END)
            self.decrypted_display.insert(1.0, garbled_msg)

            messagebox.showwarning(
                "Decryption Garbled",
                "OAEP checks failed. The ciphertext is not valid for this key "
                "or it was not produced by this RSA-OAEP configuration."
            )

        # 4) Any other unexpected error
        except Exception as e:
            messagebox.showerror("Decryption Error", f"Failed to decrypt:\n{str(e)}")


    
    def clear_all(self):
        self.plaintext_entry.delete(1.0, tk.END)
        self.ciphertext_display.delete(1.0, tk.END)
        self.ciphertext_input.delete(1.0, tk.END)
        self.decrypted_display.delete(1.0, tk.END)
        self.custom_e.delete(0, tk.END)
        self.custom_n_enc.delete(0, tk.END)
        self.custom_d.delete(0, tk.END)
        self.custom_n_dec.delete(0, tk.END)
    
    def logout(self):
        """Logout user and return to login screen"""
        try:
            # Call backend logout endpoint
            self.session.post(f"{API_URL}/logout")
        except:
            pass  # Ignore errors, just clear local session
        
        # Clear session cookies
        self.session.cookies.clear()
        
        # Destroy current window and show login screen
        self.root.destroy()
        root = tk.Tk()
        login_app = LoginWindow(root, lambda username, full_name, sess: RSADemoApp(tk.Toplevel() if root.winfo_exists() else tk.Tk(), username, full_name, sess))
        root.mainloop()
    
    @staticmethod
    def on_login_success_handler(root, username, full_name, session):
        """Handle successful login after logout"""
        for widget in root.winfo_children():
            widget.destroy()
        app = RSADemoApp(root, username, full_name, session)



def main():
    root = tk.Tk()
    
    def on_login_success(username, full_name, session):
        # Destroy login window
        for widget in root.winfo_children():
            widget.destroy()
        
        # Create main app
        app = RSADemoApp(root, username, full_name, session)
    
    # Start with login window
    login_app = LoginWindow(root, on_login_success)
    root.mainloop()


if __name__ == "__main__":
    main()
