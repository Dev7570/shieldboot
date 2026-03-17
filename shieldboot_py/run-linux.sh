#!/bin/bash
# ShieldBoot Python GUI Launcher — Linux/macOS
echo "ShieldBoot Python Launcher"

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "[!] Python 3 not found."
    echo "    Ubuntu/Debian: sudo apt install python3 python3-tk"
    echo "    macOS:         brew install python-tk"
    exit 1
fi

# Check tkinter
python3 -c "import tkinter" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "[!] tkinter not found."
    echo "    Ubuntu/Debian: sudo apt install python3-tk"
    echo "    Fedora:        sudo dnf install python3-tkinter"
    echo "    macOS:         brew install python-tk"
    exit 1
fi

# Install requirements
pip3 install -r "$(dirname "$0")/requirements.txt" --quiet 2>/dev/null

# Launch (with sudo for full disk access)
if [ "$EUID" -ne 0 ]; then
    echo "[!] For full disk scanning, run with sudo:"
    echo "    sudo bash run-linux.sh"
    echo "    Starting in limited mode..."
fi

python3 "$(dirname "$0")/shieldboot_gui.py"
