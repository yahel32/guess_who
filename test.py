from network_analyzer import *


def main():
    path = "pcap-03.pcapng"
    analyzer = AnalyzeNetwork(path)
    # print(analyzer.get_ips())
    # print(analyzer.get_macs())
    # print(analyzer.get_info_by_ip("172..1.1"))
    # print(analyzer.get_info())
    print(analyzer)


if __name__ == "__main__":
    main()
