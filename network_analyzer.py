from scapy.all import *
from mac_vendor_lookup import MacLookup

IGNORED_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


class AnalyzeNetwork:
    def __init__(self, pcap_path):
        """
        pcap_path (string): path to a pcap file
        """
        self.devices = []
        self.by_ip = {}
        self.by_mac = {}
        self.os = {}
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

    def resolve_pings(self):
        for dev in self.devices:
            self.os[str(dev)] = {"Windows", "Linux", "MacOS"}
        for frame in self.frames:
            if ICMP in frame:
                dev = str(self.by_ip[frame[IP].src])
                if frame[IP].ttl == 128:
                    self.os[dev] = {"Windows"}
                elif frame[IP].ttl == 64:
                    self.os[dev].discard("Windows")
                if frame[IP].flags.DF == 1:
                    self.os[dev] = {"Linux"}
                elif frame[IP].flags.DF == 0:
                    self.os[dev].discard("Linux")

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
        """returns a dict with all information about the device with
        given MAC address"""
        mac = mac.lower()
        return self.by_mac.get(mac, {"MAC": mac, "IP": "Unknown", "VENDOR": "Unknown"})

    def get_info_by_ip(self, ip):
        """returns a dict with all information about the device with
        given IP address"""
        return self.by_ip.get(ip, {"MAC": "Unknown", "IP": ip, "VENDOR": "Unknown"})

    def get_info(self):
        """returns a list of dicts with information about every
        device in the pcap"""
        return [(dev, self.os[str(dev)]) for dev in self.devices]

    def guess_os(self, device_info):
        """returns assumed operating system of a device"""
        return self.os(str(device_info))

    def __repr__(self):
        return f"AnalyzeNetwork(devices={len(self.devices)})"

    def __str__(self):
        return "\n".join(
            f"IP: {d['IP']:<15} | MAC: {d['MAC']:<17} | Vendor: {d['VENDOR']} | OS: {self.os[str(d)]}"
            for d in self.devices
        )
