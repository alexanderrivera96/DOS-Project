#!/usr/bin/env python
"""
Port Security Monitor - Detects and blocks MAC spoofing attacks
Monitors OVS flow entries and updates firewall rules
"""

import subprocess
import time
import re

PORT_TABLE = {}  # {MAC: IP}
BLOCKED_MACS = set()
L2_CONFIG_FILE = "/home/ubuntu/pox/l2firewall.config"

def get_flow_entries():
    """Get current flow entries from OVS"""
    try:
        result = subprocess.check_output(['sudo', 'ovs-ofctl', 'dump-flows', 's1'])
        return result
    except subprocess.CalledProcessError as e:
        return ""

def parse_flows(flow_output):
    """Extract MAC and IP pairs from flow entries"""
    mac_ip_pairs = []
    
    # Regex to find dl_src (MAC) and nw_src (IP)
    for line in flow_output.split('\n'):
        mac_match = re.search(r'dl_src=([0-9a-f:]+)', line)
        ip_match = re.search(r'nw_src=([0-9.]+)', line)
        
        if mac_match and ip_match:
            mac = mac_match.group(1)
            ip = ip_match.group(1)
            mac_ip_pairs.append((mac, ip))
    
    return mac_ip_pairs

def check_port_security(mac, ip):
    """Check if MAC-IP combination is valid"""
    if mac in BLOCKED_MACS:
        return False
    
    if mac in PORT_TABLE:
        if PORT_TABLE[mac] != ip:
            print("[VIOLATION] MAC %s was %s, now using %s - BLOCKING!" % (mac, PORT_TABLE[mac], ip))
            BLOCKED_MACS.add(mac)
            return False
    else:
        print("[NEW] Registered MAC %s with IP %s" % (mac, ip))
        PORT_TABLE[mac] = ip
    
    return True

def update_firewall_config():
    """Update l2firewall.config with blocked MACs"""
    with open(L2_CONFIG_FILE, 'w') as f:
        f.write("id,mac_0,mac_1\n")
        rule_id = 1
        for mac in BLOCKED_MACS:
            # Block this MAC from communicating with any destination
            f.write("%d,%s,any\n" % (rule_id, mac))
            rule_id += 1
    print("[CONFIG] Updated %s with %d blocked MACs" % (L2_CONFIG_FILE, len(BLOCKED_MACS)))

def main():
    print("=" * 60)
    print("Port Security Monitor - MAC Spoofing Detection")
    print("=" * 60)
    print("Monitoring OVS flows for MAC spoofing attacks...")
    print("Press Ctrl+C to stop\n")
    
    while True:
        try:
            flows = get_flow_entries()
            pairs = parse_flows(flows)
            
            violations_found = False
            for mac, ip in pairs:
                if not check_port_security(mac, ip):
                    violations_found = True
            
            if violations_found:
                update_firewall_config()
                print("[ACTION] Firewall rules updated! Blocked MACs:", list(BLOCKED_MACS))
                print("[NOTE] Restart POX with L3Firewall to apply blocking rules\n")
            
            time.sleep(2)  # Check every 2 seconds
            
        except KeyboardInterrupt:
            print("\n\nStopping Port Security Monitor...")
            print("Final Statistics:")
            print("  - Tracked MACs: %d" % len(PORT_TABLE))
            print("  - Blocked MACs: %d" % len(BLOCKED_MACS))
            if BLOCKED_MACS:
                print("  - Blocked: %s" % list(BLOCKED_MACS))
            break
        except Exception as e:
            print("Error: %s" % str(e))
            time.sleep(2)

if __name__ == "__main__":
    main()
