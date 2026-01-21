import sys
import struct
import socket

class GlobalHeader:

	def __init__(self, buffer ,magic_number =0,version_minor =0,version_major = 0,thiszone = 0,sigfigs = 0,snaplen = 0,network =0):
		self.magic_number, self.version_minor, self.version_major, self.thiszone, self.sigfigs, self.snaplen, self.network = struct.unpack('IHHiIII', buffer)

class PacketHeader:		

	def __init__(self,ts_sec = 0,ts_usec = 0,packet_length = 0	,orig_len = 0):
		self.ts_sec = ts_sec
		self.ts_usec = ts_usec
		self.packet_length = packet_length
		self. orig_len = orig_len

	def set_header(self, buffer):
		self.ts_sec, self.ts_usec, self.packet_length, self.orig_len = struct.unpack('IIII', buffer)

class IPV4Header:

	def set_header_length(self, value,header_length = 0):
		result = struct.unpack('B', value)[0]
		self.header_length = (result & 15) * 4

	def set_total_len(self, buffer,total_length=0):
		self.total_length = int.from_bytes(buffer, byteorder='big')
	
	def set_ip(self, buffer1, buffer2,source_ip = 0,destination_ip = 0):
		self.source_ip = socket.inet_ntoa(buffer1)
		self.destination_ip = socket.inet_ntoa(buffer2)

	def set_packet_id(self, buffer,packet_id = 0):
		self.packet_id = int.from_bytes(buffer, byteorder='big')

	def set_fragment_offset(self, buffer,flags = 0,fragment_offset = 0):
		num0 = hex(((buffer[0] & 224) >> 5))
		num1 = ((buffer[0] & 16) >> 4) * 16 * 16 * 16
		num2 = (buffer[0] & 15) * 16 * 16
		num3 = ((buffer[1] & 240) >> 4) * 16
		num4 = (buffer[1] & 15)
		self.flags = num0
		self.fragment_offset = (num1 + num2 + num3 + num4) * 8

	def set_ttl(self, buffer,ttl = 0):
		self.ttl = struct.unpack('B', buffer)[0]

	def set_protocol(self, buffer,protocol = 0):
		self.protocol = struct.unpack('B', buffer)[0]
		
class UDPHeader:
	
	src_port = 0
	dst_port = 0
	udp_length = 0
	checksum = 0

	def set_src_port(self, buffer):
		result = struct.unpack('BB', buffer)
		self.src_port = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

	def set_dst_port(self, buffer):
		result = struct.unpack('BB', buffer)
		self.dst_port = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

	def set_udp_len(self, buffer):
		result = struct.unpack('BB', buffer)
		self.udp_length = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

	def set_checksum(self, buffer):
   	 	self.checksum = int.from_bytes(buffer, byteorder='big')

		
class ICMPHeader:

	type_num = 0
	code = 0
	src_port = 0
	dst_port = 0
	sequence = 0

	def set_type(self, buffer):
		result = struct.unpack('B', buffer)[0]
		self.type_num = int(result)

	def set_code(self, buffer):
		result = struct.unpack('B', buffer)[0]
		self.code = int(result)

	def set_src_port(self, buffer):
		result = struct.unpack('BB', buffer)
		self.src_port = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

	def set_dst_port(self, buffer):
		result = struct.unpack('BB', buffer)
		self.dst_port = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

	def set_sequence(self, buffer):
		result = struct.unpack('BB', buffer)
		self.sequence = int(str(hex(result[0])) + str(hex(result[1]))[2:], 16)

class Packet:

	header = 0	
	ipv4 = 0			
	icmp = 0			
	udp = 0			
	data = 0		
	payload = 0			
	timestamp = 0		

	def __init__(self):
		self.header = PacketHeader()
		self.ipv4 = IPV4Header()
		self.icmp = ICMPHeader()
		self.udp = UDPHeader()
		self.data = b''
		self.payload = 0
		self.timestamp = 0

	def set_header(self, buffer):
		self.header.set_header(buffer)

	def set_data(self, buffer):
		self.data = buffer

	def set_number(self, value):
		self.number = value

	def set_rtt(self, p):
		rtt = p.timestamp - self.timestamp
		self.RTT_value = round(rtt, 8)

	def set_timestamp(self, orig_time):
		seconds = self.header.ts_sec
		microseconds = self.header.ts_usec
		self.timestamp = 1000 * round(seconds + microseconds * 0.000000001 - orig_time, 6)

	def set_ipv4(self):
		offset = 14 
		self.ipv4.set_header_length(self.data[offset+0: offset+1])
		self.ipv4.set_total_len(self.data[offset+2: offset+4])
		self.ipv4.set_packet_id(self.data[offset+4: offset+6])
		self.ipv4.set_fragment_offset(self.data[offset+6: offset+8])
		self.ipv4.set_ttl(self.data[offset+8: offset+9])
		self.ipv4.set_protocol(self.data[offset+9: offset+10])
		self.ipv4.set_ip(self.data[offset+12: offset+16], self.data[offset+16: offset+20])

	def set_icmp(self):
		offset = 14 + self.ipv4.header_length
		self.icmp.set_type(self.data[offset+0: offset+1])
		self.icmp.set_code(self.data[offset+1: offset+2])
		# windows
		if self.icmp.type_num == 8 or self.icmp.type_num == 0:
			self.icmp.set_sequence(self.data[offset+6: offset+8])
		#linux
		offset += 8 + self.ipv4.header_length
		if offset+4 <= self.header.packet_length:
			if self.icmp.type_num != 8 and self.icmp.type_num != 0:
				self.icmp.set_sequence(self.data[offset+6: offset+8]) 
			self.icmp.set_src_port(self.data[offset+0: offset+2])
			self.icmp.set_dst_port(self.data[offset+2: offset+4])
		else:
			self.icmp.src_port = 0
			self.icmp.dst_port = 0		

	def set_udp(self):
		offset = 14 + self.ipv4.header_length
		self.udp.set_src_port(self.data[offset+0: offset+2])
		self.udp.set_dst_port(self.data[offset+2: offset+4])
		self.udp.set_udp_len(self.data[offset+4: offset+6])
		self.udp.set_checksum(self.data[offset+6: offset+8])

# Get filename from command line
if len(sys.argv) != 2:
	print('Unexpected input. Usage: python3 TraceRouteAnalyzer.py <sample_trace_file.cap>')
	exit()

input_file = sys.argv[1]

# Opening pcap file in the binary mode
f = open(input_file, 'rb')

global_header = GlobalHeader(f.read(24))

# Protocols
protocol_map = {1: 'ICMP', 17: 'UDP'}
used_protocols = {}

# Lists to store packets
src = []
dst = []
pcap_start_time = None

packet_counter = 0

while True:
	packet_counter += 1

	packet_header_data = f.read(16)

	# Terminate if reached end of file or empty byte
	if packet_header_data == b'':
		break

	# Creating packet and parse header
	packet = Packet()
	packet.set_header(packet_header_data)
	packet.set_number(packet_counter)

	packet_length = packet.header.packet_length

	if pcap_start_time is None:
		seconds = packet.header.ts_sec
		microseconds = packet.header.ts_usec
		pcap_start_time = round(seconds + microseconds * 0.000001, 6)
	
	packet.set_data(f.read(packet_length))

	# Parse IPV4 header
	packet.set_ipv4()

	if packet.ipv4.protocol == 1:
		packet.set_icmp()
		dst.append(packet)
		used_protocols[1] = 'ICMP'
	
	if packet.ipv4.protocol == 17:
		packet.set_udp()
		src.append(packet)
		# condition to find the right UDP packets
		if not 33434 <= packet.udp.dst_port <= 33529:
			continue
		used_protocols[17] = 'UDP'
		
	# Ignoring all other packets with protocols
	if packet.ipv4.protocol not in protocol_map:
		continue

# Windows
if any(p.icmp.type_num == 8 for p in dst):

	all_icmp_packets = dst
	src = []
	dst = []
	
	for p in all_icmp_packets:
		if p.icmp.type_num == 8:
			src.append(p)
		if p.icmp.type_num == 11 or p.icmp.type_num == 0: 
			dst.append(p)

	intermediate = []
	intermediate_packets = []
	rtt_by_router = {}

	for p1 in src:
		for p2 in dst:
			if p1.icmp.sequence == p2.icmp.sequence:
				if p2.ipv4.source_ip not in intermediate:
					intermediate.append(p2.ipv4.source_ip)
					intermediate_packets.append(p2)
					rtt_by_router[p2.ipv4.source_ip] = []
			
				p1.set_timestamp(pcap_start_time)
				p2.set_timestamp(pcap_start_time)
				rtt_by_router[p2.ipv4.source_ip].append(p2.timestamp-p1.timestamp)

# Linux
else:
	intermediate = []
	intermediate_packets = []
	rtt_by_router = {}

	for p1 in src:
		for p2 in dst:
			if p1.udp.src_port == p2.icmp.src_port: 
				if p2.ipv4.source_ip not in intermediate:
					intermediate.append(p2.ipv4.source_ip)
					intermediate_packets.append(p2)
					rtt_by_router[p2.ipv4.source_ip] = []
				
				p1.set_timestamp(pcap_start_time)
				p2.set_timestamp(pcap_start_time)
				rtt_by_router[p2.ipv4.source_ip].append(p2.timestamp-p1.timestamp)

fragments_by_id = {}

for packet in src:
	if packet.ipv4.packet_id not in fragments_by_id:
		fragments_by_id[packet.ipv4.packet_id] = []

	fragments_by_id[packet.ipv4.packet_id].append(packet)

# checking fragment count
fragment_total = 0
for identity in fragments_by_id:
	if len(fragments_by_id[identity]) > 1:
		fragment_total += 1


# Output

print('The IP address of the source node:', src[0].ipv4.source_ip)
print('The IP address of ultimate destination node:', src[0].ipv4.destination_ip)
print('The IP addresses of the intermediate destination nodes:')
for i in range(len(intermediate)-1):
	print(f'\trouter {i+1}: {intermediate[i]}')
	
print()

print('The values in the protocol field of IP headers:')
for protocol in sorted(used_protocols):
	print(f'\t{protocol}: {used_protocols[protocol]}')

print()

if fragment_total == 0:
	print('The number of fragments created from the original datagram is:', fragment_total)
	print('The offset of the last fragment is:', fragment_total, '\n')
else:
	for identity in fragments_by_id:
		if len(fragments_by_id[identity]) > 1:
			print('The number of fragments created from the original datagram', identity, 'is:', len(fragments_by_id[identity]))
			
			offset = max(packet.ipv4.fragment_offset for packet in fragments_by_id[identity])
			print('The offset of the last fragment is:', offset, '\n')
			break

# printing RTT average time and standard deviation
for i in range(len(intermediate)):
	values = rtt_by_router[intermediate[i]]
	n = len(values)
	avg = round(sum(values) / n, 6)
	variance = sum((x - avg) ** 2 for x in values) / n
	std = round(variance ** 0.5, 6)
	print('The avg RTT between', src[0].ipv4.source_ip, 'and', intermediate[i], 'is:', avg, 'ms, the s.d. is:', std, 'ms')