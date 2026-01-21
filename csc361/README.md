
# TCP Traffic Analysis

This project is a Python-based TCP traffic analyzer aimed at understanding and evaluating the state management of the Transmission Control Protocol (TCP) in network communications.

## Project Overview

This program parses and processes a TCP trace file to compute summary information about TCP connections. It identifies TCP connections based on a 4-tuple (source IP, source port, destination IP, destination port) and tracks their behavior, such as state transitions, packet counts, data bytes, and connection durations.

## Requirements

- Python 3 (available on `linux.csc.uvic.ca`)
- No third-party packages should be used outside the standard Python libraries available on `linux.csc.uvic.ca`.

### File Structure

- `tcp.py`: Contains the main program logic for parsing and analyzing TCP data.
- `packet_struct.py`: Contains the structure definitions and helper functions to parse packet data.

### Input

- `sample-capture-file.cap`: The TCP trace file used to test and analyze network traffic.

### Output

The program will generate summarized information in the format outlined below. Refer to `outputformat.pdf` for guidelines on formatting the output.

## Usage

1. **Run the Program**:
   Execute the main script (`tcp.py`) using the following command:
   ```bash
   python3 tcp.py sample-capture-file.cap
   ```
   If you want to export to txt using piping with 
   ```
   python3 tcp.py <test_cap_file>  > <text_output_file> 

   ```

Example:
      

   Additionally, it will print statistical results for the entire trace:
   - Number of reset and open connections at trace end.
   - Number of pre-established connections (i.e., those starting without a SYN).
   - Number and statistics (min, mean, max) of complete connections, including:
     - Duration
     - RTT (Round Trip Time)
     - Packet count
     - Receive window sizes

