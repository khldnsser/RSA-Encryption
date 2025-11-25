#!/usr/bin/env python3
"""
Minimal Flask test to diagnose 403 issue
"""
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

@app.route('/test', methods=['GET', 'POST'])
def test():
    print(f"Request received: {request.method} {request.path}")
    return jsonify({"status": "ok", "method": request.method}), 200

if __name__ == '__main__':
    print("Starting minimal test server on port 5001...")
    app.run(debug=True, port=5001)
