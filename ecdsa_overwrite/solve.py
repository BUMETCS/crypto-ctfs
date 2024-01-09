#!/usr/bin/env sage

import base64
import json
from hashlib import sha256, sha512
from coincurve import PublicKey, verify_signature, PrivateKey
from Crypto.Cipher import AES
from telnetlib import Telnet
from server_config import flag
from base64 import b64encode

HOST = ("127.0.0.1", 4444)
CURVE_ORDER_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
BLOCK_SIZE = 16
# TODO: Remove repeated_nonce = b'\x00' * 10 + b'\x01'

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')

def get_pubkey(tn: Telnet):
    """Get the public key from the server."""
    welcome = read(tn)
    print(welcome.get('message'))
    write(tn, {'method': 'get_pubkey'})
    response = read(tn)
    print("Public Key:", response.get('message'))

    return response.get('message')

def get_encrypted_pk(tn: Telnet):
    """Get the encrypted private key from the server."""
    write(tn, {'method': 'get_encrypted_pk'})
    response = read(tn)
    # print(response);
    print("Encrypted Private Key:", response.get('ct'), "Tag:", response.get('tag'))

    return response.get('ct'), response.get('tag')

def sign(tn: Telnet, encrypted_privkey, pk_tag):
    """Causes the server to sign a message with a disturbed private key."""
    write(tn, {'method': 'sign', 'encrypted_privkey': encrypted_privkey, 'message': 'test'.encode().hex(), 'tag': pk_tag})
    response = read(tn)
    print("Response:", response)
    return response.get('message')

def get_flag(tn: Telnet, priv_key):
    write(tn, {'method': 'get_flag', 'key': priv_key})
    response = read(tn)
    return response.get('message')

def get_hashkey(tn: Telnet):
    write(tn, {'method': 'get_hashkey'})
    response = read(tn)
    return response.get('message')

def negate_point(public_key):
    """Negate a PublicKey point."""
    key_bytes = public_key.format(compressed=False)
    # Extract coordinates (skip the first byte, which is 0x04)
    x = int.from_bytes(key_bytes[1:33], 'big')
    y = int.from_bytes(key_bytes[33:], 'big')
    negated_y = (-y) % CURVE_ORDER_P
    return PublicKey.from_point(x, negated_y)

def forge_tag(legit_ct, ct_tag, chosen_ct, hashkey):
    forged_tag = bytes_to_poly(ct_tag)
    num_blocks = len(legit_ct) // BLOCK_SIZE + 1
    hashkey_poly = bytes_to_poly(hashkey)

    # Subtract c blocks
    # TODO: Check the exponentiation
    for i in range(0, len(legit_ct), 16):
        forged_tag -= bytes_to_poly(legit_ct[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16 - 1)

    # Re-add c' blocks
    for i in range(0, len(chosen_ct), 16):
        forged_tag += bytes_to_poly(chosen_ct[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16 - 1)

    return chosen_ct, poly_to_bytes(forged_tag)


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
        pk = get_pubkey(tn)
        pk = PublicKey(bytes.fromhex(pk))
        
        # Get the encrypted private key
        encrypted_pk, pk_tag = get_encrypted_pk(tn)

        # Get the encrypted private key a second time to have the server generate two encryptions with the same nonce
        encrypted_pk_diff, pk_tag_diff = get_encrypted_pk(tn)

        # Convert cyphertext + aad to polynomial
        # Pad the ciphertext to be a multiple of 8 bytes
        # Here, 48 bytes = 3 chunks of 16 bytes
        ct1 = bytes.fromhex(encrypted_pk)
        ct1 += b'\x00' * (-(len(ct1)) % 8)
        tag1 = bytes.fromhex(pk_tag)

        ct2 = bytes.fromhex(encrypted_pk_diff)
        ct2 += b'\x00' * (-(len(ct2)) % 8)
        tag2 = bytes.fromhex(pk_tag_diff)

        # Convert each of the 16 bytes of ct1 into polynomials (3 chunks of 16 in total)
        # Afterwards, construct the tags symbolically as an evaluation of the polynomial t0 = a0*h^6 + a1*h^5 + c0*h^4 + c1*h^3 + c2*h^2 + l0*h + s
        # Expected to be a degree 3 poly
        f = 0
        for i in range(0, len(ct1), 16):
            f *= x
            f += bytes_to_poly(ct1[i:i + 16]) + bytes_to_poly(ct2[i:i + 16])
            print(ct1[i:i + 16].hex())
            print(ct2[i:i + 16].hex())
            print(f)
        f *= x * x
        f += bytes_to_poly(tag1) + bytes_to_poly(tag2)
        print("Equation: ", f)

        print("Actual Hashkey: ", get_hashkey(tn))
        # Roots to recover the hashkey
        for root, _ in f.roots():
            bytes_root = poly_to_bytes(root)
            print("Root:", bytes_root)
            print("Hex Root:", bytes_root.hex())
            key1 = sha256(poly_to_bytes(root)).digest()
            dig = sha512(key1).digest()
            aeskey1 = dig[16:32]
            print("AES Key:", aeskey1.hex())

        # Test: Init the cypher
        # aad = b''
        # cipher = AES.new(bytes_root, AES.MODE_GCM, nonce = repeated_nonce)
        # cipher.update(aad)

        #ct = b64encode(bytes.fromhex(encrypted_pk)).decode('utf-8')
        #ct = base64.b64decode(ct)
        #tag = b64encode(bytes.fromhex(pk_tag)).decode('utf-8')
        #tag = base64.b64decode(tag)
        #cipher.decrypt_and_verify(ct, tag)

        # Flip bits of the key to get the flag
        disturb_hex = '00' * 31 + '01' # LSB
        disturb_bytes = bytes.fromhex(disturb_hex)

        """
        for i in range(32 * 8): # 32 bytes * 8 bits per byte
            shifted_disturb = int.from_bytes(disturb_bytes, byteorder='big') << i
            shifted_disturb_bytes = shifted_disturb.to_bytes(32, byteorder='big')
            flip = shifted_disturb_bytes.ljust(32,b'\0')
            # Enclave will decrypt the private key and sign the message (using the flipped bit)
            flip_priv = PrivateKey(bytes([_a ^ _b for _a, _b in zip(bytes.fromhex(encrypted_pk), flip)]))
            
            # Sign a message with the disturbed private key
            # Use hashkey to forge MACs for ciphertexts
            forge_tag(ct1, tag1, flip_priv, hashkey)
            sig = sign(tn, flip_priv.to_hex(), pk_tag)
            # print("Signature:", sig)

            generator_point = PublicKey.from_point(GENERATOR_X, GENERATOR_Y)
            scalar_bytes = (2 ** i).to_bytes(32, byteorder='big')
            multiplied_generator_point = generator_point.multiply(scalar_bytes)
            negated_generator_point = negate_point(multiplied_generator_point)

            # Add the generator point to the public key
            pk_plus = pk.combine([multiplied_generator_point])
            # print("PK + Generator: ", pk_plus.format().hex())
            pk_minus = pk.combine([negated_generator_point])
            # print("PK - Generator: ", pk_minus.format().hex())

            # Verify the signatures. If PK Plus is true, then the bit is 0. If PK Minus is true, then the bit is 1.
            if verify_signature(bytes.fromhex(sig), 'test'.encode(), pk_plus.format()):
                privkey = '0' + privkey
            elif verify_signature(bytes.fromhex(sig), 'test'.encode(), pk_minus.format()):
                privkey = '1' + privkey
        
        # Format the privkey for submission
        privkey_bytes = int(privkey, 2).to_bytes((len(privkey) + 7) // 8, byteorder='big')  
        privkey = PrivateKey.from_hex(privkey_bytes.hex())
        print("Private Key:", privkey.to_hex())
        print("Flag:", get_flag(tn, privkey.to_hex()))
        """
        
if __name__ == "__main__":
    bit_flip_attack()
        
