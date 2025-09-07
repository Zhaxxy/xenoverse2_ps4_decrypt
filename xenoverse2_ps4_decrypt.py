import argparse
from typing import Callable, BinaryIO
from pathlib import Path

import struct
from io import BytesIO
import hashlib

from Crypto.Cipher import AES


XENOVERSE_2_PS4_SAVE_HEADER_KEY = b'PR]-<Q9*WxHsV8rcW!JuH7k_ug:T5ApX'
XENOVERSE_2_PS4_SAVE_HEADER_INITIAL_VALUE = b'_Y7]mD1ziyH#Ar=0'
XENOVERSE_2_PS4_SAVE_MAGIC_HEADER = b'H\x89\x01L'
INTERNAL_KEY_OFFSETS = (0x1c,0x4c)


class Xenoverse2Ps4Error(Exception):
    """
    Raise if a bad save
    """

# below functions starting with `_second` are from
# https://github.com/bawsdeep/xenoverse2_crypt_checksum/blob/1b184ad7cb09b8ea4df9d4a7284358ae403e9c27/xv2tool.py#L106-L194
def _second_calculate_checksum(data: bytes, start_offset: int) -> int:
    if start_offset >= len(data):
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    checksum = 0
    num_blocks = (len(data) - start_offset) // 0x20
    for i in range(num_blocks):
        checksum += data[start_offset + (i * 0x20)]
        checksum &= 0xFF
    return checksum


def _second_checksum8(data: bytes) -> int:
    return _second_calculate_checksum(data,0x80)


def _second_checksum2(data: bytes) -> int:
    return _second_calculate_checksum(data,0xA0)


def _second_checksum3(data: bytes) -> int:
    if len(data) < 0x80:
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    return (data[0x6C] + data[0x70] + data[0x74] + data[0x78]) & 0xFF


def _second_checksum4(data: bytes) -> int:
    if len(data) < 0x80:
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    return (data[0x3C] + data[0x40] + data[0x44] + data[0x48]) & 0xFF


def _second_checksum5(data: bytes) -> int:
    if len(data) < 0x80:
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    checksum = 0
    for i in range(8):
        checksum += data[0x4C + i * 4]
        checksum &= 0xFF
    return checksum


def _second_checksum6(data: bytes) -> int:
    if len(data) < 0x40:
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    checksum = 0
    for i in range(8):
        checksum += data[0x1C + i * 4]
        checksum &= 0xFF
    return checksum


def _second_checksum7(data: bytes) -> int:
    if len(data) < 0x14:
        raise Xenoverse2Ps4Error('Decrypted save is too small')
    checksum = 0
    for i in range(14):
        checksum += data[0x06 + i]
        checksum &= 0xFF
    return checksum


def _second_checksum1(data: bytes) -> int:
    return (
        data[0x05] +
        data[0x15] +
        data[0x16] +
        data[0x17] +
        data[0x18] +
        data[0x19] +
        data[0x1A] +
        data[0x1B]
    ) & 0xFF


def decrypt_xenoverse2_ps4(enc_save: BinaryIO, dec_save_output: BinaryIO, *, check_hash: bool = True) -> None:
    if enc_save.read(4) != XENOVERSE_2_PS4_SAVE_MAGIC_HEADER:
        raise Xenoverse2Ps4Error('Save does not have correct header, most likley wrong save passed')
    enc_save.seek(0x10)
    og_hash = enc_save.read(0x10)

    if check_hash:
        md5_hash = hashlib.md5()
        md5_hash.update(enc_save.read())
        if md5_hash.digest() != og_hash:
            raise Xenoverse2Ps4Error('md5 hash missmatch')
        enc_save.seek(0x20)


    dec_header = AES.new(XENOVERSE_2_PS4_SAVE_HEADER_KEY,AES.MODE_CTR,initial_value=XENOVERSE_2_PS4_SAVE_HEADER_INITIAL_VALUE,nonce=b'').decrypt(enc_save.read(0x80))
    enc_data_test = enc_save.read(16)
    for key_offset in INTERNAL_KEY_OFFSETS:
        key = dec_header[key_offset:key_offset + 0x20]
        initial_value = dec_header[key_offset + 0x20:key_offset + (0x20 + 0x10)]
        new_key = AES.new(key,AES.MODE_CTR,initial_value=initial_value,nonce=b'')
        test_data = new_key.decrypt(enc_data_test)
        if test_data.startswith(b'#SAV'):
            break
    else: # no break
        raise Xenoverse2Ps4Error('Could not find internal save encryption key')

    enc_save.seek(0x20 + 0x80)
    new_key = AES.new(key,AES.MODE_CTR,initial_value=initial_value,nonce=b'')
    decrypted_save = bytearray(new_key.decrypt(enc_save.read()))

    decrypted_save[-1] = key_offset

    dec_save_output.write(dec_header)
    dec_save_output.write(decrypted_save)


def encrypt_xenoverse2_ps4(dec_save: BinaryIO, enc_save_output: BinaryIO, *, calc_second_checkum_things: bool = True) -> None:
    dec_save.seek(-1,2)
    dec_save_file_size_minus_one = dec_save.tell() - 0x80

    key_offset = dec_save.read(1)[0] # index 0 as convient way to convert byte to int
    if key_offset not in INTERNAL_KEY_OFFSETS:
        raise Xenoverse2Ps4Error('Could not find my sneaky key offset, did you decrypt this using another tool?')


    if calc_second_checkum_things:
        dec_save.seek(0,2)
        checking_dec_save_og_size_minus_1 = dec_save.tell() - 1
        dec_save.seek(0)
        checking_dec_save = bytearray(dec_save.read(checking_dec_save_og_size_minus_1) + b'\x00')
        
        check8 = _second_checksum8(checking_dec_save)
        
        temp_enc_save = BytesIO()
        encrypt_xenoverse2_ps4(dec_save,temp_enc_save,calc_second_checkum_things=False)
        check2 = _second_checksum2(temp_enc_save.getvalue())
        
        check3 = _second_checksum3(checking_dec_save)
        check4 = _second_checksum4(checking_dec_save)
        check5 = _second_checksum5(checking_dec_save)
        check6 = _second_checksum6(checking_dec_save)
        check7 = _second_checksum7(checking_dec_save)

        checking_dec_save[0x15] = check7
        checking_dec_save[0x16] = check6
        checking_dec_save[0x17] = check5
        checking_dec_save[0x18] = check4
        checking_dec_save[0x19] = check3
        checking_dec_save[0x1B] = check2
        checking_dec_save[0x1A] = check8
        
        check1 = _second_checksum1(checking_dec_save)
        checking_dec_save[0x14] = check1
        
        dec_save = BytesIO(checking_dec_save)


    dec_save.seek(key_offset)

    key = dec_save.read(0x20)
    initial_value = dec_save.read(0x10)
    new_key = AES.new(key,AES.MODE_CTR,initial_value=initial_value,nonce=b'')
    dec_save.seek(0)

    enc_header = AES.new(XENOVERSE_2_PS4_SAVE_HEADER_KEY,AES.MODE_CTR,initial_value=XENOVERSE_2_PS4_SAVE_HEADER_INITIAL_VALUE,nonce=b'').decrypt(dec_save.read(0x80))
    enc_save = new_key.encrypt(dec_save.read(dec_save_file_size_minus_one) + b'\x00')



    md5_hash = hashlib.md5()
    md5_hash.update(enc_header)
    md5_hash.update(enc_save)


    enc_save_output.write(XENOVERSE_2_PS4_SAVE_MAGIC_HEADER)
    enc_save_output.write(struct.pack('<i',len(enc_save) + len(enc_header) + 0x20))
    enc_save_output.write(struct.pack('<i',len(enc_save) + len(enc_header)))
    enc_save_output.write(b'\x00\x00\x00\x00')
    enc_save_output.write(md5_hash.digest())
    enc_save_output.write(enc_header)
    enc_save_output.write(enc_save)


def main() -> None:
    tool_desc: str = 'Tool to encode and decode files'
    input_file_desc: str = 'Input file path to encode/decode'
    output_file_desc: str = 'Output file path of decoded/encoded file'
    encode_desc: str = 'Encode the input_file, otherwise decode it'
    encode_function: Callable[[BinaryIO,BinaryIO],None] = encrypt_xenoverse2_ps4
    decode_function: Callable[[BinaryIO,BinaryIO],None] = decrypt_xenoverse2_ps4
    in_memory: bool = True

    tool_desc = 'Tool to decrypt and encrypt DRAGON BALL XENOVERSE 2 saves from the PS4 (mounted save)'
    input_file_desc = 'XENOVERSE 2 save (eg SDATA000.DAT) to decrypt/encrypt'
    output_file_desc = 'Output file path of encrypted/decrypted save (eg SDATA000.DAT.dec)'
    encode_desc = 'Encrypt the save, otherwise decrypt it'

    parser = argparse.ArgumentParser(description=tool_desc)

    parser.add_argument('input_file',help=input_file_desc)
    parser.add_argument('output_file',help=output_file_desc)

    parser.add_argument('-e','--encode',help=encode_desc,action='store_true')

    args = parser.parse_args()

    do_func = encode_function if args.encode else decode_function
    if in_memory:
        empty_file = BytesIO()
        my_file = BytesIO(Path(args.input_file).read_bytes())

        with open(args.output_file,'wb') as f:
            do_func(my_file,empty_file)
            f.write(empty_file.getvalue())
    else:
        raise NotImplementedError('All files fully loaded into memory')


if __name__ == '__main__':
    main()
