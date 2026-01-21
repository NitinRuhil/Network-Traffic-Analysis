import struct

SWAPPED_VALUE = 0xD4C3B2A1
IDENTICAL_VALUE = 0xA1B2C3D4

GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16
ETHERNET_HEADER_SIZE = 14

def getNextBytes(binary, bytes):
    output = binary[0:bytes]
    binary = binary[bytes:]
    return output, binary

class IP_Header:
    src_ip = None
    dst_ip = None
    ip_header_len = None
    total_len = None

    def __init__(self):
        self.src_ip = None
        self.dst_ip = None
        self.ip_header_len = 0
        self.total_len = 0

    def get_info(self, binary, endian):
        self.get_header_len(binary[0:1])
        ip4_header, binary = getNextBytes(binary, self.ip_header_len)
        self.get_total_len(ip4_header[2:4])
        self.get_IP(ip4_header[12:16], ip4_header[16:])
        return binary

    def ip_set(self, src_ip, dst_ip):
        self.src_ip = src_ip
        self.dst_ip = dst_ip

    def header_len_set(self, length):
        self.ip_header_len = length

    def total_len_set(self, length):
        self.total_len = length

    def get_IP(self, buffer1, buffer2):
        src_addr = struct.unpack("BBBB", buffer1)
        dst_addr = struct.unpack("BBBB", buffer2)
        s_ip = (
            str(src_addr[0])+ "."+ str(src_addr[1])+ "."+ str(src_addr[2])+ "."+ str(src_addr[3])
        )
        d_ip = (
            str(dst_addr[0])+ "."+ str(dst_addr[1])+ "."+ str(dst_addr[2])+ "."+ str(dst_addr[3])
        )
        self.ip_set(s_ip, d_ip)

    def get_header_len(self, value):
        result = struct.unpack("B", value)[0]
        length = (result & 15) * 4
        self.header_len_set(length)

    def get_total_len(self, buffer):
        num1 = ((buffer[0] & 240) >> 4) * 16 * 16 * 16
        num2 = (buffer[0] & 15) * 16 * 16
        num3 = ((buffer[1] & 240) >> 4) * 16
        num4 = buffer[1] & 15
        length = num1 + num2 + num3 + num4
        self.total_len_set(length)

    def __str__(self):
        return str(self.__class__) + ": " + str(self.__dict__)

class TCP_Header:
    src_port = 0
    dst_port = 0
    seq_num = 0
    ack_num = 0
    data_offset = 0
    flags = {}
    window_size = 0
    checksum = 0
    ugp = 0

    def __init__(self):
        self.src_port = 0
        self.dst_port = 0
        self.seq_num = 0
        self.ack_num = 0
        self.data_offset = 0
        self.flags = {}
        self.window_size = 0
        self.checksum = 0
        self.ugp = 0

    def src_port_set(self, src):
        self.src_port = src

    def dst_port_set(self, dst):
        self.dst_port = dst

    def seq_num_set(self, seq):
        self.seq_num = seq

    def ack_num_set(self, ack):
        self.ack_num = ack

    def data_offset_set(self, data_offset):
        self.data_offset = data_offset

    def flags_set(self, ack, rst, syn, fin):
        self.flags["ACK"] = ack
        self.flags["RST"] = rst
        self.flags["SYN"] = syn
        self.flags["FIN"] = fin

    def win_size_set(self, size):
        self.window_size = size

    def get_src_port(self, buffer):
        num1 = ((buffer[0] & 240) >> 4) * 16 * 16 * 16
        num2 = (buffer[0] & 15) * 16 * 16
        num3 = ((buffer[1] & 240) >> 4) * 16
        num4 = buffer[1] & 15
        port = num1 + num2 + num3 + num4
        self.src_port_set(port)
        return None

    def get_dst_port(self, buffer):
        num1 = ((buffer[0] & 240) >> 4) * 16 * 16 * 16
        num2 = (buffer[0] & 15) * 16 * 16
        num3 = ((buffer[1] & 240) >> 4) * 16
        num4 = buffer[1] & 15
        port = num1 + num2 + num3 + num4
        self.dst_port_set(port)
        return None

    def get_seq_num(self, buffer):
        seq = struct.unpack(">I", buffer)[0]
        self.seq_num_set(seq)
        return None

    def get_ack_num(self, buffer):
        ack = struct.unpack(">I", buffer)[0]
        self.ack_num_set(ack)
        return None

    def get_flags(self, buffer):
        value = struct.unpack("B", buffer)[0]
        fin = value & 1
        syn = (value & 2) >> 1
        rst = (value & 4) >> 2
        ack = (value & 16) >> 4
        self.flags_set(ack, rst, syn, fin)
        return None

    def get_window_size(self, buffer1, buffer2):
        buffer = buffer2 + buffer1
        size = struct.unpack("H", buffer)[0]
        self.win_size_set(size)
        return None

    def get_data_offset(self, buffer):
        value = struct.unpack("B", buffer)[0]
        length = ((value & 240) >> 4) * 4
        self.data_offset_set(length)
        return None

    def relative_seq_num(self, orig_num):
        if self.seq_num >= orig_num:
            relative_seq = self.seq_num - orig_num
            self.seq_num_set(relative_seq)

    def relative_ack_num(self, orig_num):
        if self.ack_num >= orig_num:
            relative_ack = self.ack_num - orig_num + 1
            self.ack_num_set(relative_ack)

    def get_info(self, binary):
        self.get_src_port(binary[0:2])
        self.get_dst_port(binary[2:4])
        self.get_seq_num(binary[4:8])
        self.get_ack_num(binary[8:12])
        self.get_data_offset(binary[12:13])
        self.get_flags(binary[13:14])
        self.get_window_size(binary[14:15], binary[15:16])
        return binary

    def __str__(self):
        return str(self.__class__) + ": " + str(self.__dict__)

class packet:
    IP_header = None
    TCP_header = None
    timestamp = 0
    packet_No = 0
    RTT_value = 0
    RTT_flag = False
    buffer = None
    orig_time = 0
    incl_len = 0
    orig_len = 0

    def __init__(self):
        self.IP_header = IP_Header()
        self.TCP_header = TCP_Header()
        self.timestamp = 0
        self.packet_No = 0
        self.RTT_value = 0.0
        self.RTT_flag = False
        self.buffer = None
        self.orig_time = packet.orig_time
        self.incl_len = 0

    def get_bytes(self):
        header_size = self.IP_header.ip_header_len + self.TCP_header.data_offset
        len_with_no_buffer = self.IP_header.total_len
        return len_with_no_buffer - header_size

    def get_info(self, header_binary, endian):
        ts_sec = header_binary[0:4]
        ts_usec = header_binary[4:8]
        incl_len = struct.unpack(endian + "I", header_binary[8:12])[0]
        self.timestamp_set(ts_sec, ts_usec, self.orig_time)
        self.packet_No_set()
        self.incl_len = incl_len
        return incl_len

    def packet_data(self, binary, endian):
        binary = binary[ETHERNET_HEADER_SIZE:]
        binary = self.IP_header.get_info(binary, endian)
        binary = self.TCP_header.get_info(binary)

    def timestamp_set(self, buffer1, buffer2, orig_time):
        seconds = struct.unpack("I", buffer1)[0]
        microseconds = struct.unpack("<I", buffer2)[0]
        self.timestamp = round(seconds + microseconds * 0.000001 - orig_time, 6)

    def packet_No_set(self):
        packet.packet_No += 1
        self.packet_No = packet.packet_No
        if self.packet_No == 1:
            packet.orig_time = self.timestamp
            self.orig_time = self.timestamp
            self.timestamp = 0

    def get_RTT_value(self, p):
        rtt = p.timestamp - self.timestamp
        self.RTT_value = round(rtt, 8)

    def get_unique_id(self):
        return self.src_port

    def __str__(self):
        return str(self.__class__) + ": " + str(self.__dict__)

class Parse_Packet:
    packet_count = 0
    ip_counter = {}
    tcp_counter = {}
    result = {}
    file = None

    def __init__(self, file):
        self.file = file
        self.result = {}
        self.packet_count = 0

    def get_binary_data(self):
        self.file.seek(0)
        return self.file.read()

    def get_total_packets(self, binary):
        self.packet_count = struct.unpack("<I", binary[GLOBAL_HEADER_SIZE:GLOBAL_HEADER_SIZE + 4])[0]

    def get_packets_info(self, binary):
        offset = GLOBAL_HEADER_SIZE + 4
        for i in range(self.packet_count):
            packet_info = self.get_packet_info(binary, offset)
            self.parse_packet(packet_info)
            offset += PACKET_HEADER_SIZE + packet_info.incl_len

    def get_packet_info(self, binary, offset):
        packet_info = packet()
        header_binary = binary[offset:offset + PACKET_HEADER_SIZE]
        incl_len = packet_info.get_info(header_binary, '<')
        packet_info.packet_data(binary[offset + PACKET_HEADER_SIZE:offset + PACKET_HEADER_SIZE + incl_len], '<')
        return packet_info

    def parse_packet(self, packet):
        self.result[packet.packet_No] = {
            'src_ip': packet.IP_header.src_ip,
            'dst_ip': packet.IP_header.dst_ip,
            'src_port': packet.TCP_header.src_port,
            'dst_port': packet.TCP_header.dst_port,
            'seq_num': packet.TCP_header.seq_num,
            'ack_num': packet.TCP_header.ack_num,
            'rtt': packet.RTT_value
        }

    def generate_report(self):
        return self.result

    def __str__(self):
        return str(self.__class__) + ": " + str(self.__dict__)
