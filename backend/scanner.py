from scapy.all import ARP, Ether, srp, IP, ICMP, sr1, TCP
import socket
from mac_vendor_lookup import BaseMacLookup
import ipaddress
import threading
import time

class NetworkScanner:
    def __init__(self):
        try:
            self.mac_lookup = BaseMacLookup()
            # self.mac_lookup.update_vendors() # Optional
        except Exception as e:
            print(f"Warning: Could not initialize MacLookup: {e}")
            self.mac_lookup = None

    def get_vendor(self, mac_address):
        if not self.mac_lookup:
            return "Unknown"
        try:
            return self.mac_lookup.lookup(mac_address)
        except:
            return "Unknown"

    def get_hostname(self, ip_address):
        try:
            return socket.gethostbyaddr(ip_address)[0]
        except socket.herror:
            return "Unknown"

    def get_ttl(self, ip_address):
        try:
            # Send ICMP Echo Request
            packet = IP(dst=ip_address)/ICMP()
            reply = sr1(packet, timeout=1, verbose=0)
            if reply:
                return reply.ttl
        except Exception:
            pass
        return None

    def check_port(self, ip, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect((ip, port))
            s.close()
            return True
        except:
            return False

    def get_os_from_ttl(self, ttl):
        if not ttl:
            return "Unknown"
        # TTL heuristics
        if ttl <= 64:
            return "Linux/Unix/iOS/Android"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Cisco/Solaris"
        return "Unknown"

    def get_device_type(self, vendor, os, open_ports):
        vendor = vendor.lower()
        os = os.lower()
        
        if "apple" in vendor:
            if "ios" in os or "62078" in open_ports: # 62078 is often iPhone sync
                return "Mobile (iOS)"
            return "MacBook/iMac"
        
        if "android" in os:
            return "Mobile (Android)"
            
        if "windows" in os:
            return "Computer (Windows)"
            
        if "linux" in os:
            if 80 in open_ports or 443 in open_ports:
                return "Server/IoT"
            return "Computer (Linux)"
            
        if "google" in vendor or "amazon" in vendor:
            return "Smart Speaker/IoT"
            
        if "nintendo" in vendor or "sony" in vendor or "microsoft" in vendor:
            return "Game Console"
            
        return "Unknown Device"

    def get_local_ip_range(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            return str(network)
        except Exception as e:
            print(f"Error detecting local IP: {e}")
            return "192.168.1.1/24"

    def scan_device_details(self, ip, mac):
        vendor = self.get_vendor(mac)
        hostname = self.get_hostname(ip)
        ttl = self.get_ttl(ip)
        os_guess = self.get_os_from_ttl(ttl)
        
        # Check common ports for fingerprinting
        open_ports = []
        common_ports = [22, 80, 443, 445, 62078]
        for port in common_ports:
            if self.check_port(ip, port):
                open_ports.append(str(port))
        
        device_type = self.get_device_type(vendor, os_guess, open_ports)
        
        return {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": hostname,
            "os": os_guess,
            "type": device_type,
            "open_ports": open_ports
        }

    def scan(self, ip_range=None):
        if not ip_range:
            ip_range = self.get_local_ip_range()
            
        print(f"Scanning {ip_range}...")
        
        arp = ARP(pdst=ip_range)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether/arp

        result = srp(packet, timeout=2, verbose=0)[0]

        devices = []
        # We can parallelize detail scanning if needed, but for now sequential is safer
        for sent, received in result:
            ip = received.psrc
            mac = received.hwsrc
            details = self.scan_device_details(ip, mac)
            devices.append(details)
        
        return devices

if __name__ == "__main__":
    scanner = NetworkScanner()
    # Auto-detect test
    devices = scanner.scan() 
    for device in devices:
        print(device)
