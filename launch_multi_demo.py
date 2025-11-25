#!/usr/bin/env python3
"""
Launch multiple RSA application windows for demonstration purposes
Each window can log in as a different user
"""

import subprocess
import sys
import time

def launch_window():
    """Launch a new instance of the RSA application"""
    subprocess.Popen([sys.executable, "rsa_demo.py"])

if __name__ == "__main__":
    print("=" * 60)
    print("Multi-Window RSA Demo Launcher")
    print("=" * 60)
    print()
    print("This will launch 2 separate windows.")
    print("You can log in as different users in each window.")
    print()
    
    # Launch first window
    print("Launching Window 1...")
    launch_window()
    time.sleep(1)
    
    # Launch second window
    print("Launching Window 2...")
    launch_window()
    
    print()
    print("✓ Both windows launched!")
    print("  - Each window has its own independent session")
    print("  - You can log in as different users in each")
    print("  - Copy keys between windows for demonstration")
    print()
