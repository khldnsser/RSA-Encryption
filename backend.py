#!/usr/bin/env python3
"""
Flask Backend Server for Multi-User RSA Application
For EECE 455 - Cryptography and Network Security
"""

from flask import Flask, request, jsonify, session
from flask_cors import CORS
from database_setup import RSADatabase
from RSA import rsa_generate_keys
import os
from functools import wraps
from config_secrets import DB_HOST, DB_PORT, DB_USER, DB_PASS, DB_NAME

app = Flask(__name__)
app.secret_key = 'dev-secret-key-change-in-production'  # Fixed secret key for development
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False  # Allow non-HTTPS for local development

# Configure CORS - allow all origins for development
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Database configuration
DB_CONFIG = {
    "host": DB_HOST,
    "port": DB_PORT,
    "user": DB_USER,
    "password": DB_PASS,
    "database": DB_NAME
}

# Add request logging for debugging
@app.before_request
def log_request():
    print(f"[{request.method}] {request.path}")
    print(f"  Headers: {dict(request.headers)}")
    print(f"  Origin: {request.headers.get('Origin', 'None')}")

def login_required(f):
    """Decorator to require login for certain endpoints"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return jsonify({"error": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated_function

@app.route('/api/signup', methods=['POST'])
def signup():
    """Register a new user"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        full_name = data.get('full_name')
        
        if not all([username, password, full_name]):
            return jsonify({"error": "Missing required fields"}), 400
        
        db = RSADatabase(**DB_CONFIG)
        success = db.add_user(username, password, full_name)
        
        if success:
            return jsonify({
                "message": "User created successfully",
                "username": username
            }), 201
        else:
            return jsonify({"error": "Username already exists"}), 409
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Authenticate user and create session"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not all([username, password]):
            return jsonify({"error": "Missing username or password"}), 400
        
        db = RSADatabase(**DB_CONFIG)
        user = db.authenticate_user(username, password)
        
        if user:
            session['username'] = username
            session['full_name'] = user['full_name']
            return jsonify({
                "message": "Login successful",
                "username": username,
                "full_name": user['full_name'],
                "has_keys": user['public_key'] is not None
            }), 200
        else:
            return jsonify({"error": "Invalid credentials"}), 401
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    """End user session"""
    session.clear()
    return jsonify({"message": "Logged out successfully"}), 200

@app.route('/api/generate-keys', methods=['POST'])
@login_required
def generate_keys():
    """Generate RSA key pair for the logged-in user"""
    try:
        data = request.get_json()
        bits = data.get('bits', 512)
        
        if bits not in [256, 512, 1024, 2048]:
            return jsonify({"error": "Invalid key size. Choose 256, 512, or 1024, 2048"}), 400
        
        # Generate keys
        keys = rsa_generate_keys(bits=bits, e=65537, return_details=True)
        public_key = keys["public"]   # (e, n)
        private_key = keys["private"]  # (d, n)
        
        # Store in database
        db = RSADatabase(**DB_CONFIG)
        success = db.update_keys(session['username'], private_key, public_key)
        
        if success:
            return jsonify({
                "message": "Keys generated successfully",
                "public_key": {
                    "e": public_key[0],
                    "n": public_key[1]
                },
                "private_key": {
                    "d": private_key[0],
                    "n": private_key[1]
                },
                "details": {
                    "p": keys["p"],
                    "q": keys["q"],
                    "phi": keys["phi"],
                    "bits": bits
                }
            }), 200
        else:
            return jsonify({"error": "Failed to store keys"}), 500
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/my-keys', methods=['GET'])
@login_required
def get_my_keys():
    """Retrieve the logged-in user's keys"""
    try:
        db = RSADatabase(**DB_CONFIG)
        user = db.get_user(session['username'])
        
        if user and user['public_key'] and user['private_key']:
            return jsonify({
                "public_key": user['public_key'],
                "private_key": user['private_key']
            }), 200
        else:
            return jsonify({"error": "No keys found. Generate keys first."}), 404
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/public-keys', methods=['GET'])
@login_required
def get_public_keys():
    """Get all users' public keys"""
    try:
        db = RSADatabase(**DB_CONFIG)
        public_keys = db.get_all_public_keys()
        
        return jsonify({
            "public_keys": public_keys
        }), 200
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({"status": "ok", "message": "Backend is running"}), 200

@app.route('/api/check-session', methods=['GET'])
def check_session():
    """Check if user is logged in"""
    if 'username' in session:
        return jsonify({
            "logged_in": True,
            "username": session['username'],
            "full_name": session.get('full_name', '')
        }), 200
    else:
        return jsonify({"logged_in": False}), 200

def init_database():
    """Initialize database on startup"""
    try:
        db = RSADatabase(**DB_CONFIG)
        db.init_database()
        print("✓ Database initialized successfully")
        return True
    except Exception as e:
        print(f"✗ Database initialization failed: {e}")
        print(f"  Error type: {type(e).__name__}")
        print("  Make sure PostgreSQL is running")
        print("  Backend will start anyway, but database operations will fail")
        return False

if __name__ == '__main__':
    print("=" * 60)
    print("RSA Backend Server - EECE 455")
    print("=" * 60)
    print()
    
    # Initialize database (non-fatal)
    db_ok = init_database()
    if not db_ok:
        print("\n⚠️  WARNING: Database not available!")
        print("   The server will start, but signup/login won't work")
    print()
    
    print("Starting Flask server on http://localhost:5001")
    print("=" * 60)
    print()
    app.run(debug=True, port=5001, host='0.0.0.0')

