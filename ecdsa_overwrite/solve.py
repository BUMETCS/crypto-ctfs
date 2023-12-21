import socket
import json
import hashlib
from coincurve import PublicKey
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

def verify_signature(public_key, message, signature):
    # Assuming the message is a string, it should be converted to bytes
    message_bytes = message.encode()

    # Hash the message if necessary (depends on how the signature was created)
    message_hash = hashlib.sha256(message_bytes).digest()

    # Verify the signature
    is_valid = public_key.verify(signature, message_hash)

    return is_valid

def bit_flip_attack():
    with Telnet(*HOST) as tn:
        pk = get_pk(tn)
        pk = PublicKey(bytes.fromhex(pk))

        # A demo with flipping the LSB of the private key
        # Generate a signature with the least significant bit of the private key flipped
        disturb = '00' * 31 + '01'
        sig = enroll(tn, disturb)
        print("Signature:", sig)

        Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
        Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
        
        generator_point = PublicKey.from_point(Gx, Gy)
        negated_generator_point = negate_point(generator_point)

        # Add the generator point to the public key
        pk_plus = pk.combine([generator_point])
        print("PK + Generator: ", pk_plus.format().hex())

        pk_minus = pk.combine([negated_generator_point])
        print("PK - Generator: ", pk_minus.format().hex())

        # Verify the signature
        print(verify_signature(pk_plus, 'test', bytes.fromhex(sig)))

        # Verify the signature
        print(verify_signature(pk_minus, 'test', bytes.fromhex(sig)))
        
        # get solution
        # print("Flag:", get_flag(tn, pk))
        
if __name__ == "__main__":
    bit_flip_attack()
        
