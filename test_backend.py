#!/usr/bin/env python3
"""
Quick diagnostic script to test backend connectivity
"""
import requests

print("Testing backend connectivity...")
print("=" * 60)

try:
    # Test health endpoint
    response = requests.get("http://localhost:5000/api/health", timeout=2)
    print(f"✓ Backend is responding!")
    print(f"  Status: {response.status_code}")
    print(f"  Response: {response.text}")
except requests.exceptions.ConnectionError:
    print("✗ Cannot connect to backend on port 5000")
    print("  The backend server is not running or not accessible")
except requests.exceptions.Timeout:
    print("✗ Backend connection timed out")
except Exception as e:
    print(f"✗ Error: {e}")

print()
print("Testing signup endpoint...")
print("=" * 60)

try:
    response = requests.post(
        "http://localhost:5000/api/signup",
        json={
            "username": "test@example.com",
            "password": "test123",
            "full_name": "Test User"
        },
        headers={"Content-Type": "application/json"},
        timeout=2
    )
    print(f"✓ Signup endpoint responded!")
    print(f"  Status: {response.status_code}")
    print(f"  Response: {response.text}")
except requests.exceptions.ConnectionError:
    print("✗ Cannot connect to backend")
except Exception as e:
    print(f"✗ Error: {e}")
