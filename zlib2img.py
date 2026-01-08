import zlib
import struct
from loguru import logger
import sys
from tqdm import tqdm
import argparse
import os

logger.remove()
logger.add(sys.stderr, format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <yellow>{level}</yellow> | {message}")

argparser = argparse.ArgumentParser(description="Decompress zlib into system.img")
argparser.add_argument("input", help="Path to the input file")
argparser.add_argument("output", help="Path to the output file")
args = argparser.parse_args()

INPUT_FILE = args.input
OUTPUT_FILE = args.output
file_size = os.path.getsize(INPUT_FILE)

with open(INPUT_FILE, 'rb') as f_in, open(OUTPUT_FILE, 'wb') as f_out:
    chunk_count = 0
    with tqdm(total=file_size, unit='B', unit_scale=True, desc="Decompressing") as pbar:
        while True:
            current_pos = f_in.tell()
            size_data = f_in.read(4)
            
            if not size_data or len(size_data) < 4 or size_data == b'\x00\x00\x00\x00':
                pbar.update(file_size - current_pos)
                break
            
            compressed_size = struct.unpack('<I', size_data)[0]
            
            if compressed_size > 10 * 1024 * 1024:
                logger.warning(f"Invalid chunk size {compressed_size} at {hex(current_pos)}, stopping.")
                break

            compressed_data = f_in.read(compressed_size)
            pbar.update(4 + len(compressed_data))

            try:
                decompressed_data = zlib.decompress(compressed_data)
                f_out.write(decompressed_data)
                chunk_count += 1
                    
            except zlib.error:
                break

logger.success(f"Successfully extracted {chunk_count} chunks to {OUTPUT_FILE}")