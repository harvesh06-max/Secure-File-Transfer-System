import zlib


def calculate_crc(data):
    """
    Calculate CRC-32 for the given data.
    """

    return zlib.crc32(data) & 0xffffffff


def crc_to_bytes(crc):
    """
    Convert CRC integer to 4 bytes.
    """

    return crc.to_bytes(
        4,
        byteorder="big"
    )


def bytes_to_crc(data):
    """
    Convert 4 bytes back to CRC integer.
    """

    return int.from_bytes(
        data,
        byteorder="big"
    )