def getNextBytes(binary, bytes):
    output = binary[0:bytes]
    binary = binary[bytes:]
    return output, binary