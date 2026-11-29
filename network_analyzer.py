from scapy.all import *
from mac_vendor_lookup import MacLookup

IGNORED_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}
WELL_KNOWN_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH/SFTP",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    587: "SMTP (Submission)",
    8080: "HTTP-Alt",
}


class AnalyzeNetwork:
    def __init__(self, pcap_path):
        """
        pcap_path (string): path to a pcap file
        """
        self.devices = []
        self.by_ip = {}
        self.by_mac = {}
        self.os = {}
        self.programs = {}

        self.frames = rdpcap(pcap_path)
        for frame in rdpcap(pcap_path):
            if Ether in frame:
                for mac in (frame[Ether].src, frame[Ether].dst):
                    self.upsert(mac=mac)
            if IP in frame:
                for ip in (frame[IP].src, frame[IP].dst):
                    self.upsert(ip=ip)
            if ARP in frame and frame[ARP].op in (1, 2):
                self.upsert(ip=frame[ARP].psrc, mac=frame[ARP].hwsrc)
                if frame[ARP].op == 2:
                    self.upsert(ip=frame[ARP].pdst, mac=frame[ARP].hwdst)

        self.resolve_vendors()
        self.resolve_pings()
        self.resolve_programs()

    def dev_key(self, dev):
        """unique key for dev dict"""
        return id(dev)

    def resolve_programs(self):
        "detect programs that use known ports"
        for dev in self.devices:
            self.programs[self.dev_key(dev)] = set()

        for frame in self.frames:
            if IP not in frame:
                continue

            src_dev = self.by_ip.get(frame[IP].src)
            dst_dev = self.by_ip.get(frame[IP].dst)

            if TCP in frame:
                sport, dport = frame[TCP].sport, frame[TCP].dport
            elif UDP in frame:
                sport, dport = frame[UDP].sport, frame[UDP].dport
            else:
                continue

            if dport in WELL_KNOWN_PORTS:
                prog = WELL_KNOWN_PORTS[dport]
                if src_dev:
                    self.programs[self.dev_key(src_dev)].add(f"{prog} Client")
                if dst_dev:
                    self.programs[self.dev_key(dst_dev)].add(f"{prog} Server")

            if sport in WELL_KNOWN_PORTS:
                prog = WELL_KNOWN_PORTS[sport]
                if src_dev:
                    self.programs[self.dev_key(src_dev)].add(f"{prog} Server")
                if dst_dev:
                    self.programs[self.dev_key(dst_dev)].add(f"{prog} Client")

    def resolve_pings(self):
        for dev in self.devices:
            self.os[self.dev_key(dev)] = {"Windows", "Linux", "MacOS"}
        for frame in self.frames:
            if ICMP in frame:
                key = self.dev_key(self.by_ip[frame[IP].src])
                if frame[IP].ttl == 128:
                    self.os[key] = {"Windows"}
                elif frame[IP].ttl == 64:
                    self.os[key].discard("Windows")
                if frame[IP].flags.DF == 1:
                    self.os[key] = {"Linux"}
                elif frame[IP].flags.DF == 0:
                    self.os[key].discard("Linux")

    def upsert(self, ip=None, mac=None):
        """
        update and insert the ip and mac using ip packets
        and ethernet and arp frames
        """

        # check ignored mac and ip addresses
        mac = mac.lower() if mac and mac.lower() not in IGNORED_MACS else None
        ip = ip if ip and ip != "0.0.0.0" else None
        if not ip and not mac:
            return

        dev_ip, dev_mac = self.by_ip.get(ip), self.by_mac.get(mac)

        if dev_ip and dev_mac and dev_ip is not dev_mac:
            self.devices.remove(dev_ip)
            dev = dev_mac
        else:
            dev = dev_mac or dev_ip
            if not dev:
                dev = {"MAC": "Unknown", "IP": "Unknown", "VENDOR": "Unknown"}
                self.devices.append(dev)

        if mac:
            dev["MAC"] = mac
            self.by_mac[mac] = dev
        if ip:
            dev["IP"] = ip
            self.by_ip[ip] = dev

    def resolve_vendors(self):
        """
        resolve all vendors for stored mac addresses
        """
        lookup = MacLookup()
        for mac, dev in self.by_mac.items():
            try:
                dev["VENDOR"] = lookup.lookup(mac)
            except Exception:
                pass

    def get_ips(self):
        """returns a list of ip addresses (strings) that appear in
        the pcap"""
        return list(self.by_ip.keys())

    def get_macs(self):
        """returns a list of MAC addresses (strings) that appear in
        the pcap"""
        return list(self.by_mac.keys())

    def get_info_by_mac(self, mac):
        mac = mac.lower()
        dev = self.by_mac.get(mac)
        if not dev:
            return {
                "MAC": mac,
                "IP": "Unknown",
                "VENDOR": "Unknown",
                "OS": set(),
                "PROGRAMS": set(),
            }
        return self.format_device_info(dev)

    def get_info_by_ip(self, ip):
        dev = self.by_ip.get(ip)
        if not dev:
            return {
                "MAC": "Unknown",
                "IP": ip,
                "VENDOR": "Unknown",
                "OS": set(),
                "PROGRAMS": set(),
            }
        return self.format_device_info(dev)

    def format_device_info(self, dev):
        k = self.dev_key(dev)
        return {
            **dev,
            "OS": self.os.get(k, set()),
            "PROGRAMS": self.programs.get(k, set()),
        }

    def get_info(self):
        """Returns a list of dicts with information about every device in the pcap."""
        return [self.format_device_info(dev) for dev in self.devices]

    def guess_os(self, device_info):
        return self.os.get(self.dev_key(device_info), set())

    def __repr__(self):
        return f"AnalyzeNetwork(devices={len(self.devices)})"

    def __str__(self):
        return "\n".join(
            f"IP: {d['IP']:<15} | MAC: {d['MAC']:<17} | Vendor: {d['VENDOR']} "
            f"| OS: {self.os.get(self.dev_key(d))} | Programs: {self.programs.get(self.dev_key(d))}"
            for d in self.devices
        )
