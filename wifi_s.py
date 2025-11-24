#!/usr/bin/env python3
import subprocess
import re
import os
import sys
import logging
import time
import json
import ctypes
from collections import defaultdict
from scapy.all import *
from scapy.layers.dot11 import Dot11

# --- Configuration ---
WORDLIST_PATH = r"C:\wordlists\rockyou.txt"
LOG_FILE = "wifi_tester.log"
HANDSHAKE_DIR = "handshakes"
MAX_DEAUTH_ATTEMPTS = 3
DEAUTH_DELAY = 5  # seconds between deauth attempts
NPCAST_BIN = r"C:\WINDOWS\system32\Npcap\WlanHelper.exe"
# --- Logging Setup ---
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('WiFiTester')

def is_admin():
    """Check if running as admin on Windows"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def setup_environment():
    """Create required directories and check Npcap installation"""
    os.makedirs(HANDSHAKE_DIR, exist_ok=True)
    
    # Verify Npcap is installed and WlanHelper exists
    if not os.path.exists(NPCAST_BIN):
        logger.error("Npcap WlanHelper not found at expected location")
        print("[!] Npcap with WlanHelper is required. Please install from:")
        print("[!] https://npcap.com")
        return False
    return True

def get_npcap_interfaces():
    """Get wireless interfaces using Npcap's WlanHelper"""
    try:
        result = subprocess.run([NPCAST_BIN, "showinterfaces"], 
                              capture_output=True, text=True, check=True)
        
        interfaces = []
        for line in result.stdout.split('\n'):
            if "dapter" in line and "Wireles" in line:  # Matches "Adapter" and "Wireless"
                parts = line.split(' - ')
                if len(parts) > 1:
                    interface = {
                        'name': parts[0].strip(),
                        'description': parts[1].strip()
                    }
                    interfaces.append(interface)
        return interfaces
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to get Npcap interfaces: {e}")
        return []

def set_monitor_mode(interface, enable=True):
    """Attempt to set monitor mode using Npcap's WlanHelper"""
    try:
        mode = "monitor" if enable else "managed"
        result = subprocess.run([NPCAST_BIN, interface['name'], "mode", mode],
                              capture_output=True, text=True, check=True)
        return "success" in result.stdout.lower()
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to set monitor mode: {e}")
        return False

def scan_with_npcap(interface, duration=10):
    """Scan for WiFi networks using Npcap in monitor mode"""
    networks = defaultdict(list)
    
    def packet_handler(pkt):
        if pkt.haslayer(Dot11):
            if pkt.type == 0 and pkt.subtype == 8:  # Beacon frame
                networks[pkt.info.decode('utf-8', errors='ignore')].append({
                    'bssid': pkt.addr2,
                    'channel': int(ord(pkt[Dot11Elt:3].info)),
                    'signal': -(256-ord(pkt.notdecoded[-4:-3]))
                })
    
    print(f"\n[*] Scanning for networks on {interface['name']} for {duration} seconds...")
    try:
        # Set monitor mode first
        if not set_monitor_mode(interface):
            print("[-] Failed to enable monitor mode")
            return None
            
        # Start sniffing
        sniff(iface=interface['name'], prn=packet_handler, timeout=duration)
        return dict(networks)
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        return None
    finally:
        set_monitor_mode(interface, enable=False)

def main():
    if not is_admin():
        print("[!] This script must be run as Administrator")
        sys.exit(1)
        
    if not setup_environment():
        sys.exit(1)
    
    # Get wireless interfaces
    interfaces = get_npcap_interfaces()
    if not interfaces:
        print("[-] No wireless interfaces found via Npcap")
        print("[!] Make sure your wireless adapter is supported by Npcap")
        sys.exit(1)
    
    # Select interface
    print("\nAvailable wireless interfaces:")
    for i, iface in enumerate(interfaces, 1):
        print(f"{i}. {iface['name']} ({iface['description']})")
    
    while True:
        try:
            choice = int(input("\nSelect interface to use (1-{}): ".format(len(interfaces))))
            if 1 <= choice <= len(interfaces):
                selected_interface = interfaces[choice-1]
                break
            print("Invalid selection. Try again.")
        except ValueError:
            print("Please enter a valid number.")
    
    # Main menu
    while True:
        print("\n==== WiFi Security Testing with Npcap ====")
        print("1. Scan for networks (Monitor Mode)")
        print("2. Capture traffic (promiscuous mode)")
        print("3. Exit")
        
        try:
            choice = int(input("\nSelect an option (1-3): "))
        except ValueError:
            print("Please enter a number")
            continue
            
        if choice == 1:
            networks = scan_with_npcap(selected_interface)
            if networks:
                print("\nDetected Networks:")
                for i, (ssid, data) in enumerate(networks.items(), 1):
                    print(f"{i}. {ssid or '[Hidden]'}")
                    for ap in data:
                        print(f"   - BSSID: {ap['bssid']} Channel: {ap['channel']} Signal: {ap['signal']}dBm")
                print("\nNote: For full packet capture and WPA handshakes,")
                print("consider using Wireshark with Npcap's monitor mode.")
            
        elif choice == 2:
            print("\n[*] Starting packet capture in promiscuous mode...")
            print("[*] Press Ctrl+C after 10 seconds to stop")
            try:
                sniff(iface=selected_interface['name'], prn=lambda x: x.summary(), timeout=10)
            except Exception as e:
                print(f"Capture error: {e}")
            
        elif choice == 3:
            print("\n[*] Cleaning up and exiting...")
            set_monitor_mode(selected_interface, enable=False)
            break

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Unexpected error: {str(e)}")
        logger.error(f"Unexpected error: {str(e)}", exc_info=True)
        sys.exit(1)
