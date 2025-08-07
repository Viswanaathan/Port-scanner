import argparse
import socket
from scapy.all import ARP, Ether, srp

def scan_network(ip_range):
    print(f"\n🔍 Scanning network: {ip_range}")
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=0)[0]
    devices = []

    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})

    return devices

def scan_ports(ip, ports):
    print(f"\n🔓 Scanning ports on {ip}")
    open_ports = []

    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except Exception:
            pass

    return open_ports

def main():
    parser = argparse.ArgumentParser(description="Network Scanner")
    parser.add_argument("--ip", required=True, help="Target IP range (e.g. 192.168.1.0/24)")
    parser.add_argument("--ports", default="22,80,443", help="Comma-separated list of ports to scan")
    args = parser.parse_args()

    ports = [int(p.strip()) for p in args.ports.split(",")]
    devices = scan_network(args.ip)

    print(f"\n📡 Active Devices Found: {len(devices)}")
    for device in devices:
        print(f"IP: {device['ip']}, MAC: {device['mac']}")
        open_ports = scan_ports(device['ip'], ports)
        if open_ports:
            print(f"  Open Ports: {', '.join(map(str, open_ports))}")
        else:
            print("  No open ports found.")

if __name__ == "__main__":
    main()