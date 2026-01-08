import pefile
import os
from loguru import logger
import sys
import struct
import datetime
from tqdm import tqdm
import argparse

logger.remove()
logger.add(sys.stderr, format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <yellow>{level}</yellow> | {message}")

argparser = argparse.ArgumentParser(description="Extract attachments from a PE file overlay")
argparser.add_argument("file", help="Path to the PE file")
args = argparser.parse_args()

FILE_NAME = args.file

def windows_filetime_to_datetime(filetime_low, filetime_high):
    filetime = (filetime_high << 32) | filetime_low
    epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    return epoch + datetime.timedelta(microseconds=filetime / 10)

logger.info("Start parsing PE file")

pe = pefile.PE(FILE_NAME)

overlay_offset = pe.get_overlay_data_start_offset()
total_size = os.path.getsize(FILE_NAME)
overlay_size = total_size - overlay_offset

logger.info(f"Overlay offset: {overlay_offset}")
logger.info(f"Total size: {total_size}")
logger.info(f"Overlay size: {overlay_size}")

logger.info("Start extracting attachment")

with open(FILE_NAME, "rb") as f:
    f.seek(overlay_offset)
    overlay_data = f.read(overlay_size)
    with open("attachment.bin", "wb") as out_file:
        out_file.write(overlay_data)
    logger.info("Attachment extracted to attachment.bin")

logger.info("Start parsing attachment")

with open("attachment.bin", "rb") as f:
    header = f.read(256)

    ts1_low, ts1_high = struct.unpack('<II', header[0:8])
    ts2_low, ts2_high = struct.unpack('<II', header[8:16])
    reserved = struct.unpack('<Q', header[16:24])[0]
    unk_val = struct.unpack('<I', header[24:28])[0]
    pkg_name_len = struct.unpack('<I', header[28:32])[0]
    file_count = struct.unpack('<I', header[32:36])[0]

    logger.info(f"Time 1: {windows_filetime_to_datetime(ts1_low, ts1_high)}")
    logger.info(f"Time 2: {windows_filetime_to_datetime(ts2_low, ts2_high)}")
    logger.info(f"Package Name Length: {pkg_name_len}")

    cursor = 36
    pkg_name_bytes = header[cursor : cursor + pkg_name_len * 2]
    logger.info(f"Package Name: {pkg_name_bytes.decode('utf-16le')}")
    cursor += pkg_name_len * 2

    logger.info(f"File Count: {file_count}")

    file_entries = []

    for entry_index in range(file_count):
        name_len = struct.unpack('<I', header[cursor:cursor+4])[0]
        cursor += 4
        size = struct.unpack('<I', header[cursor:cursor+4])[0]
        cursor += 4
        name_bytes = header[cursor : cursor + name_len*2]
        logger.info(f"File {entry_index + 1} Name: {name_bytes.decode('utf-16le')}")
        logger.info(f"File {entry_index + 1} Size: {size}")
        cursor += name_len * 2
        ts3_low, ts3_high = struct.unpack('<II', header[cursor:cursor+8])
        logger.info(f"File {entry_index + 1} Time: {windows_filetime_to_datetime(ts3_low, ts3_high)}")
        cursor += 8

        file_entries.append({
            "name": name_bytes.decode("utf-16le"),
            "size": size,
            "timestamp": windows_filetime_to_datetime(ts3_low, ts3_high)
        })

    data_offset = cursor
    logger.info(f"Data sector offset: {data_offset}")

    success_count = 0
    chunk_size = 1024 * 1024

    with open("attachment.bin", "rb") as f_in:
        f_in.seek(data_offset)

        for entry in file_entries:
            file_name = entry["name"]
            file_size = entry["size"]
            is_cab = file_name.endswith(".cab")
            
            logger.info(f"Processing: {file_name}")

            with open(file_name, "wb") as f_out:
                with tqdm(total=file_size, unit='B', unit_scale=True, unit_divisor=1024, leave=False) as pbar:
                    remaining = file_size
                    check_signature = is_cab

                    while remaining > 0:
                        current_chunk_size = min(chunk_size, remaining)
                        chunk = f_in.read(current_chunk_size)
                        
                        if not chunk:
                            break

                        if is_cab:
                            chunk = bytearray(chunk)
                            for i in range(len(chunk)):
                                chunk[i] ^= 0xFF
                            
                            if check_signature:
                                if chunk[:4] != b'MSCF':
                                    logger.error(f"Decrypted CAB file {file_name} has invalid signature")
                                    break
                                check_signature = False

                        f_out.write(chunk)
                        remaining -= len(chunk)
                        pbar.update(len(chunk))
            
            success_count += 1
            logger.info(f"Extracted file: {file_name}")

    if success_count == file_count:
        logger.success("All files extracted successfully")
    else:
        logger.warning("Some files failed to extract")

    logger.success("Extraction process completed")