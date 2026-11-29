from network_analyzer import *


def main():
    path = "pcap-00.pcapng"
    analyzer = AnalyzeNetwork(path)
    # print(analyzer.get_ips())
    # print(analyzer.get_macs())
    # print(analyzer.get_info_by_ip("172.17.1.1"))
    # print(analyzer.get_info_by_mac("00:1c:7f:bf:cb:bd"))
    print(analyzer)


if __name__ == "__main__":
    main()
