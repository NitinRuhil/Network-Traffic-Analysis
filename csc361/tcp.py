import sys
import packet_struct
from packet_struct import *

DEFAULT_HTTP_PORT = 80

GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16
ETHERNET_HEADER_SIZE = 14

packets = []
indent = "    "

def main():
    capFile = importFile()
    global_header_bin, remaining_file_data = getNextBytes(
        capFile, GLOBAL_HEADER_SIZE
    )
    global_header_obj = packet_struct.Global_Header()
    global_header_obj.get_global_header_into(global_header_bin)
    endian = global_header_obj.endian

    while remaining_file_data:
        remaining_file_data = parsePacket(remaining_file_data, endian)

    local_packet_list = packets
    connections = []
    while local_packet_list:
        local_packet_list, connection = parseConnections(local_packet_list, connections)

    connection_obj_list = []
    partA(connections)
    print("B) Connections' details:\n")
    for connection in connections:
        connection_obj = packet_struct.Connection_detail()
        connection_obj.get_info(connection)
        connection_obj.print_partb()
        connection_obj_list.append(connection_obj)

    reset_connections = 0
    open_connections = 0
    complete_connections = []
    print("\nC) General\n")
    for connection_obj in connection_obj_list:
        if connection_obj.complete:
            complete_connections.append(connection_obj)
        if connection_obj.status[2] != 0:
            reset_connections += 1
        if connection_obj.status[1] == 0:
            open_connections += 1

    print(
        "Total number of complete TCP connections: {}".format(len(complete_connections))
    )
    print("Number of reset TCP connections: {}".format(reset_connections))
    print(
        "Number of TCP connections that were still open when the trace capture ended: {}".format(
            open_connections
        )
    )
    print("\nD) Complete TCP connections:\n")
    partD(complete_connections)

def importFile():
    try:
        with open(sys.argv[1], "rb") as f:
            return f.read()
    except OSError:
        print("An OSError was thrown in importFile")
        sys.exit()
    except Exception:
        print("There was an error in importFile")
        sys.exit()

def parsePacket(binary, endian):
    packet_header, binary = getNextBytes(binary, PACKET_HEADER_SIZE)
    packet_obj = packet_struct.packet()
    size_packet_data = packet_obj.get_info(packet_header, endian)
    remaining_packet_data, binary = getNextBytes(binary, size_packet_data)
    packet_obj.packet_data(remaining_packet_data, endian)
    packets.append(packet_obj)
    return binary

def parseConnections(local_packet_list, connections):
    top = local_packet_list[0]
    unique_id = top.get_unique_id()
    in_connections = False
    for index, connection in enumerate(connections):
        unique_id_existing = connection[0].get_unique_id()
        if unique_id[0] in unique_id_existing:
            if unique_id[1] in unique_id_existing:
                in_connections = True
                connection.append(top)
                connections[index] = connection
                return local_packet_list[1:], connections
    if not in_connections:
        connection = [top]
        connections.append(connection)
        return local_packet_list[1:], connections

def partA(connections):
    print("A) Total number of TCP connections: {}\n".format(len(connections)))

def partD(complete_connections):
    times = []
    rtts = []
    packets = []
    windows = []
    for connection_obj in complete_connections:
        times.append(connection_obj.duration)
        rtts.append(0)
        packets.append(connection_obj.packets_total)
        for window in connection_obj.window_list:
            windows.append(window)
    min_time_duration = min(times)
    mean_time_duration = round(sum(times) / len(times), 6)
    max_time_duration = max(times)
    min_rtt = min(rtts)
    mean_rtt = round(sum(rtts) / len(rtts), 6)
    max_rtt = max(rtts)
    min_packets = min(packets)
    mean_packets = round(sum(packets) / len(packets), 6)
    max_packets = max(packets)
    min_window = min(windows)
    mean_window = round(sum(windows) / len(windows), 6)
    max_window = max(windows)
    print("Minimum time duration: {} seconds".format(min_time_duration))
    print("Mean time duration: {} seconds".format(mean_time_duration))
    print("mean_time_duration: {} seconds\n".format(max_time_duration))
    print("Minimum RTT value: {} seconds".format(min_rtt))
    print("Mean RTT value: {} seconds".format(mean_rtt))
    print("Maximum RTT value: {} seconds\n".format(max_rtt))
    print(
        "Minimum number of packets including both send/received: {} packets".format(
            min_packets
        )
    )
    print(
        "Mean number of packets including both send/received: {} packets".format(
            mean_packets
        )
    )
    print(
        "Maximum number of packets including both send/received: {} packets\n".format(
            max_packets
        )
    )
    print(
        "Minimum receive window size including both send/received: {} bytes".format(
            min_window
        )
    )
    print(
        "Mean receive window size including both send/received: {} bytes".format(
            mean_window
        )
    )
    print(
        "Maximum receive window size including both send/received: {} bytes".format(
            max_window
        )
    )

if __name__ == "__main__":
    main()
