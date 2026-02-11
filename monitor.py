# ── CONFIG (inline) ───────────────────────────────────────────
SUSPICIOUS_PORTS = [4444, 1337, 31337, 6666, 9999, 23, 445, 3389]
PORT_SCAN_THRESHOLD = 10
TIME_WINDOW = 60
TRAFFIC_SPIKE_THRESHOLD = 100
ALERT_COLORS = {
    "HIGH":   "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW":    "\033[96m",
    "RESET":  "\033[0m"
}
LOG_FILE = "alerts.log"

# ── SECTION A: Imports & Data Structures ──────────────────────
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
from datetime import datetime
import threading, time

ip_port_map   = defaultdict(set)
ip_pkt_count  = defaultdict(int)
ip_timestamps = defaultdict(list)
alerts_fired  = set()
lock = threading.Lock()


# ── SECTION B: Alert Engine ───────────────────────────────────
def fire_alert(level, alert_type, src_ip, detail):
    key = f"{src_ip}-{alert_type}"
    if key in alerts_fired:
        return

    alerts_fired.add(key)

    color = ALERT_COLORS.get(level, "")
    reset = ALERT_COLORS["RESET"]
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    msg = f"[{timestamp}] [{level}] {alert_type} | SRC: {src_ip} | {detail}"
    print(f"{color}{msg}{reset}")

    with open(LOG_FILE, "a") as f:
        f.write(msg + "\n")


# ── SECTION C: Packet Analysis Logic ─────────────────────────
def analyze_packet(packet):
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    now = time.time()

    with lock:
        ip_timestamps[src_ip].append(now)
        ip_timestamps[src_ip] = [
            t for t in ip_timestamps[src_ip] if now - t < TIME_WINDOW
        ]
        ip_pkt_count[src_ip] = len(ip_timestamps[src_ip])

        if packet.haslayer(TCP) or packet.haslayer(UDP):
            layer = TCP if packet.haslayer(TCP) else UDP
            dst_port = packet[layer].dport

            if dst_port in SUSPICIOUS_PORTS:
                fire_alert("HIGH", "SUSPICIOUS PORT CONTACT",
                           src_ip, f"Port {dst_port} contacted on {dst_ip}")

            ip_port_map[src_ip].add(dst_port)

        if len(ip_port_map[src_ip]) >= PORT_SCAN_THRESHOLD:
            fire_alert("HIGH", "PORT SCAN DETECTED",
                       src_ip,
                       f"{len(ip_port_map[src_ip])} unique ports scanned")

        if ip_pkt_count[src_ip] >= TRAFFIC_SPIKE_THRESHOLD:
            fire_alert("MEDIUM", "TRAFFIC SPIKE",
                       src_ip,
                       f"{ip_pkt_count[src_ip]} packets in {TIME_WINDOW}s")

        if packet.haslayer(ICMP):
            if ip_pkt_count[src_ip] > 20:
                fire_alert("MEDIUM", "ICMP FLOOD",
                           src_ip, f"High ICMP volume from {src_ip}")


# ── SECTION D: Startup & Reset Thread ────────────────────────
def reset_counters():
    while True:
        time.sleep(TIME_WINDOW)
        with lock:
            ip_port_map.clear()
            ip_pkt_count.clear()
            ip_timestamps.clear()
            alerts_fired.clear()
        print(f"\033[90m[{datetime.now().strftime('%H:%M:%S')}] Counters reset.\033[0m")

def start_monitor(interface=None):
    print("""
╔══════════════════════════════════════════╗
║       NETWORK THREAT MONITOR v1.0        ║
║       Hope Kanyerere — CyberSec          ║
╚══════════════════════════════════════════╝
    """)
    print(f"[*] Monitoring started. Log file: {LOG_FILE}")
    print(f"[*] Rules: Suspicious ports, Port scans, Traffic spikes, ICMP floods\n")

    t = threading.Thread(target=reset_counters, daemon=True)
    t.start()

    sniff(iface=interface, prn=analyze_packet, store=False)

if __name__ == "__main__":
    start_monitor()