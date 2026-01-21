
# TraceRouteAnalyzer

This Python script analyzes packet capture (PCAP) files and provides insights about the path taken by packets, including source and destination IPs, intermediate routers, protocol types, RTT (Round Trip Time) statistics, and fragmented packets.

## Requirements

- Python 3.x
- The following Python libraries:
  - `struct`
  - `socket`

These libraries are standard in Python, so no additional installations are needed for them.

## How to Run

1. **Ensure Python 3 is installed:**

   You can check if Python is installed by running the following command in your terminal:

   ```bash
   python3 --version
   ```

2. **Download the code:**

   Download the Python script `TraceRouteAnalyzer.py` to your local machine.

3. **Prepare your PCAP file:**

   You will need a `.cap` file (packet capture) to analyze. Make sure your capture file is available on your system.

4. **Run the script:**

   To run the script, use the following command in the terminal, replacing `<your_pcap_file.cap>` with the path to your capture file:

   ```bash
   python3 TraceRouteAnalyzer.py <your_pcap_file.cap>
   ```

   Example:

   ```bash
   python3 TraceRouteAnalyzer.py group1-trace1.pcap
   ```

5. **View the output:**

   After running the script, it will process the PCAP file and output the following:
   - Source and destination IP addresses
   - List of intermediate routers
   - Protocol types (e.g., ICMP, UDP)
   - Fragmentation information
   - RTT statistics

## Example Output

```bash
The IP address of the source node: 192.168.100.17
The IP address of ultimate destination node: 8.8.8.8
The IP addresses of the intermediate destination nodes:
        router 1: 142.104.68.167
        router 2: 142.104.68.1
        router 3: 192.168.9.5
        router 4: 192.168.10.1
        router 5: 192.168.8.6
        router 6: 142.104.252.37
        router 7: 142.104.252.246
        router 8: 207.23.244.242
        router 9: 206.12.3.17
        router 10: 199.212.24.64
        router 11: 206.81.80.17
        router 12: 74.125.37.91
        router 13: 72.14.237.123
        router 14: 209.85.246.219
        router 15: 209.85.250.123
        router 16: 209.85.245.65

The values in the protocol field of IP headers:
        1: ICMP
        17: UDP

The number of fragments created from the original datagram is: 0
The offset of the last fragment is: 0 

The avg RTT between 192.168.100.17 and 142.104.68.167 is: 11.214 ms, the s.d. is: 0.221054 ms
The avg RTT between 192.168.100.17 and 142.104.68.1 is: 15.712667 ms, the s.d. is: 0.570675 ms
The avg RTT between 192.168.100.17 and 192.168.9.5 is: 15.420667 ms, the s.d. is: 0.209438 ms
The avg RTT between 192.168.100.17 and 192.168.10.1 is: 16.688667 ms, the s.d. is: 0.204125 ms
The avg RTT between 192.168.100.17 and 192.168.8.6 is: 17.442667 ms, the s.d. is: 0.204533 ms
The avg RTT between 192.168.100.17 and 142.104.252.37 is: 11.519333 ms, the s.d. is: 6.200681 ms
The avg RTT between 192.168.100.17 and 142.104.252.246 is: 13.587667 ms, the s.d. is: 0.45439 ms
The avg RTT between 192.168.100.17 and 207.23.244.242 is: 14.006333 ms, the s.d. is: 0.323037 ms
The avg RTT between 192.168.100.17 and 206.12.3.17 is: 16.930667 ms, the s.d. is: 0.214772 ms
The avg RTT between 192.168.100.17 and 199.212.24.64 is: 18.181 ms, the s.d. is: 0.250728 ms
The avg RTT between 192.168.100.17 and 206.81.80.17 is: 19.434 ms, the s.d. is: 0.240753 ms
The avg RTT between 192.168.100.17 and 74.125.37.91 is: 14.242 ms, the s.d. is: 0.0 ms
The avg RTT between 192.168.100.17 and 72.14.237.123 is: 13.638 ms, the s.d. is: 4.067 ms
The avg RTT between 192.168.100.17 and 209.85.246.219 is: 19.006 ms, the s.d. is: 0.0 ms
The avg RTT between 192.168.100.17 and 209.85.250.123 is: 19.514 ms, the s.d. is: 0.0 ms
The avg RTT between 192.168.100.17 and 209.85.245.65 is: 20.806 ms, the s.d. is: 0.0 ms
The avg RTT between 192.168.100.17 and 8.8.8.8 is: 19.648667 ms, the s.d. is: 3.319851 ms
```
## Notes

- The script currently supports ICMP and UDP protocols and will ignore other protocols.
- Fragmentation information is shown only if fragments are present in the packet capture.
- Round Trip Time (RTT) statistics are calculated based on the timestamps of the packets.

Nitin Ruhil