#!/usr/bin/env python3
"""
ACDS System Initialization Script
"""
import os
from pathlib import Path

def create_directories():
    """Create required directories"""
    directories = [
        "logs",
        "logs/audit",
        "data",
        "detection/ml_models/trained",
        "detection/rules/sigma",
        "detection/rules/custom",
        "response/playbooks",
    ]

    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f"✓ Created directory: {directory}")

def check_dependencies():
    """Check if required services are running"""
    import socket

    services = {
        "Kafka": ("localhost", 9092),
        "Redis": ("localhost", 6379),
        "PostgreSQL": ("localhost", 5432),
        "Elasticsearch": ("localhost", 9200),
    }

    print("\nChecking services...")
    for name, (host, port) in services.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                print(f"✓ {name} is running on {host}:{port}")
            else:
                print(f"✗ {name} is not running on {host}:{port}")
        except Exception as e:
            print(f"✗ Error checking {name}: {e}")

def main():
    print("=" * 60)
    print("ACDS System Initialization")
    print("=" * 60)

    create_directories()
    check_dependencies()

    print("\n✓ System initialized successfully!")
    print("\nNext steps:")
    print("1. Review config/acds_config.yaml")
    print("2. Run: python main.py")
    print("3. Access dashboard at http://localhost:8080")

if __name__ == "__main__":
    main()
