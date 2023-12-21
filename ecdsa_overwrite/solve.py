import socket
import json
import hashlib
from coincurve import PublicKey, verify_signature, PrivateKey
from telnetlib import Telnet

HOST = ("127.0.0.1", 4444)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')

def get_pk(tn: Telnet) -> str:
    welcome = read(tn)
    print(welcome.get('message'))
    write(tn, {'method': 'get_pk'})
    response = read(tn)
    # print("Response:", response)
    print("Public Key:", response.get('message'))

    return response.get('message')

def enroll(tn: Telnet, disturb):
    write(tn, {'method': 'enroll', 'disturb': disturb, 'message': 'test'.encode().hex()})
    response = read(tn)
    # print("Response:", response)
    return response.get('message')

def get_flag(tn: Telnet, priv_key):
    write(tn, {'method': 'get_flag', 'key': priv_key})
    response = read(tn)
    return response.get('message')

def negate_point(public_key):
    # Convert PublicKey to bytes
    key_bytes = public_key.format(compressed=False)
    # Extract coordinates (skip the first byte, which is 0x04)
    x = int.from_bytes(key_bytes[1:33], 'big')
    y = int.from_bytes(key_bytes[33:], 'big')

    # Get the curve order (for secp256k1, it's a known value)
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

    # Negate y
    negated_y = (-y) % p

    # Create new PublicKey from negated coordinates
    return PublicKey.from_point(x, negated_y)

"""
Performs an attack by flipping each bit of the private key
We can verify the signature of the 'disturbed' private key with modified public keys to
gain information about the private key. Using the generator G and the fact that public key Q = dG, (d is private key),
We can modify the public key as follows: (d + k)G = dG + kG = Q + kG, or (d - k)G = dG - kG = Q - kG.
If the signature verifies with the added generator, then the bit is 0. 
If the signature verifies with the subtracted generator, then the bit is 1.
"""
def bit_flip_attack():
    with Telnet(*HOST) as tn:
        pk = get_pk(tn)
        pk = PublicKey(bytes.fromhex(pk))

        privkey=""

        # A demo with flipping the LSB of the private key
        # Generate a signature with the least significant bit of the private key flipped
        # Starting with the least significant bit set in the last byte
        disturb_hex = '00' * 31 + '01'
        disturb_bytes = bytes.fromhex(disturb_hex)

        for i in range(32 * 8):  # 32 bytes, each with 8 bits
            shifted_disturb = int.from_bytes(disturb_bytes, byteorder='big') << i
            
            shifted_disturb = shifted_disturb.to_bytes(32, byteorder='big')

            sig = enroll(tn, shifted_disturb.hex())
            # print("Signature:", sig)

            Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
            Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
            scalar_n = 2 ** i

            # Create the generator point
            generator_point = PublicKey.from_point(Gx, Gy)

            # Multiply the generator point by the scalar value
            generator_point = generator_point.multiply(scalar_n.to_bytes(32, byteorder='big'))
            negated_generator_point = negate_point(generator_point)

            # Add the generator point to the public key
            pk_plus = pk.combine([generator_point])
            # print("PK + Generator: ", pk_plus.format().hex())

            pk_minus = pk.combine([negated_generator_point])
            # print("PK - Generator: ", pk_minus.format().hex())

            # Verify the signatures. If PK Plus is true, then the bit is 0. If PK Minus is true, then the bit is 1.
            if verify_signature(bytes.fromhex(sig), 'test'.encode(), pk_plus.format()):
                # print("Bit is 0")
                privkey = '0' + privkey
            elif verify_signature(bytes.fromhex(sig), 'test'.encode(), pk_minus.format()):
                # print("Bit is 1")
                privkey = '1' + privkey
        
        # Format the privkey for submission
        privkey = int(privkey, 2).to_bytes((len(privkey) + 7) // 8, byteorder='big')  
        privkey_hex = privkey.hex()
        privkey = PrivateKey.from_hex(privkey_hex)
        print("Private Key:", privkey.to_hex())
        print("Flag:", get_flag(tn, privkey.to_hex()))
        
if __name__ == "__main__":
    bit_flip_attack()
        
