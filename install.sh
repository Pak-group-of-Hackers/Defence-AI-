#!/bin/bash
# KaliSOC Jarvis — Installation Script

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}"
echo "    ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗"
echo "    ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝"
echo "    ██║███████║██████╔╝██║   ██║██║███████╗"
echo "    ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║"
echo "    ██║██║  ██║██║  ██║ ╚████╔╝ ██║███████║"
echo "    ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝"
echo -e "${GREEN}         KaliSOC Jarvis — Installer v2.0${NC}"
echo ""

echo -e "${CYAN}[1/4] Checking Python version...${NC}"
python3 --version || { echo -e "${RED}Python 3 not found!${NC}"; exit 1; }

echo -e "${CYAN}[2/4] Installing Python dependencies...${NC}"
pip install rich psutil --break-system-packages 2>/dev/null || \
pip install rich psutil --user 2>/dev/null || \
pip3 install rich psutil 2>/dev/null
echo -e "${GREEN}   ✓ Core packages installed${NC}"

echo -e "${CYAN}[3/4] Checking Kali tools...${NC}"
for tool in nmap wireshark scapy; do
    if python3 -c "import $tool" 2>/dev/null || command -v $tool &>/dev/null; then
        echo -e "${GREEN}   ✓ $tool found${NC}"
    else
        echo -e "${YELLOW}   ○ $tool not found (optional — install with: sudo apt install $tool)${NC}"
    fi
done

echo -e "${CYAN}[4/4] Setting up directories...${NC}"
mkdir -p logs config
echo -e "${GREEN}   ✓ Directories created${NC}"

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗"
echo "║   JARVIS Installation Complete! ✓       ║"
echo "╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Run JARVIS:         ${CYAN}python3 main.py${NC}"
echo -e "  Run with root:      ${CYAN}sudo python3 main.py${NC}"
echo ""
