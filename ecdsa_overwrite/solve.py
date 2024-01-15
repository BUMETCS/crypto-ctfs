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
    # print("Response:", response)
    return response.get('message')

def enter_backstage(tn: Telnet, priv_key):
    write(tn, {'method': 'enter_backstage', 'key': priv_key})
    response = read(tn)
    return response.get('message')

def get_rootkey(tn: Telnet):
    write(tn, {'method': 'get_rootkey'})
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

"""
Reference: https://cryptopals.com/sets/8/challenges/63.txt

GMAC builds up a polynomial over GF(2^128) whose coefficients are the blocks of the associated data and ciphertext
The block looks something like this (assuming 16 byte blocks):

tag = a0*h^6 + a1*h^5 + c0*h^4 + c1*h^3 + c2*h^2 + len*h + s

The server uses a fixed nonce to do signatures, which means we can recover the hashkey.
In order to recover the hashkey, we solve for `h` in the above equation.
Afterwards, we can forge tags for the ciphertexts using the hashkey.

By encrypting two ciphertexts under the same nonce, we get something like the following:

tag1 = a0*h^6 + a1*h^5 + c0*h^4 + c1*h^3 + c2*h^2 + l0*h + s
tag2 =                   b0*h^4 + d0*h^3 + d1*h^2 + l1*h + s

Notice that the `s` part of the equation are the same. Addition in the field is XOR
which means we can add the two tags together to cancel out the 's' term, which leaves us with 

tag1 + tag2 = a0*h^6 + a1*h^5 + (c0 + b0)*h^4 + (c1 + d0)*h^3 + (c2 + d1)*h^2 + (l0 + l1)*h

Collecting terms to one side, we get the following polynomial. Solve for the root of the polynomial to recover the hashkey.
0 = a0*h^6 + a1*h^5 + (c0 + b0)*h^4 + (c1 + d0)*h^3 + (c2 + d1)*h^2 + (l0 + l1)*h + (t0 + t1)

Once we recover the hashkey, we can forge tags for the ciphertexts by subtracting out the ciphertext blocks
By taking a legitimate ciphertext, we can keep the 's' term the same and subtract out the original 'c' terms
and add in the new 'c' terms. Evaluating the polynomial with the hashkey will give us a new tag that will verify with the ciphertext.
"""
def forge_tag(tn, ct1, ct_1_tag, ct2, ct_2_tag, chosen_ct):
    # Convert cyphertext + aad to polynomial
    # Pad the ciphertext to be a multiple of 8 bytes
    # Here, 48 bytes = 3 chunks of 16 bytes
    encrypted_key_1 = bytes.fromhex(ct1)
    encrypted_key_1 += b'\x00' * (-(len(encrypted_key_1)) % 8)
    tag1 = bytes.fromhex(ct_1_tag)

    encrypted_key_2 = bytes.fromhex(ct2)
    encrypted_key_2 += b'\x00' * (-(len(encrypted_key_2)) % 8)
    tag2 = bytes.fromhex(ct_2_tag)

    # Convert each of the 16 bytes of ct1 into polynomials (3 chunks of 16 in total)
    # Afterwards, construct the tags symbolically as an evaluation of the polynomial t0 = a0*h^6 + a1*h^5 + c0*h^4 + c1*h^3 + c2*h^2 + l0*h + s
    # Construct a list of the coefficients
    f = 0
    for i in range(0, len(encrypted_key_1), 16):
        f *= x
        f += bytes_to_poly(encrypted_key_1[i:i + 16]) + bytes_to_poly(encrypted_key_2[i:i + 16])
    f *= x * x
    f += bytes_to_poly(tag1) + bytes_to_poly(tag2)
    # print("Equation: ", f)

    # Solve for the root of the equation to recover the hashkey
    for root, _ in f.roots():
        hashkey = poly_to_bytes(root)
    hashkey_poly = bytes_to_poly(hashkey)

    num_blocks = len(encrypted_key_1) // BLOCK_SIZE + 1
    # DEBUG: Forge the tag for the second ciphertext
    """
    debug_tag = bytes_to_poly(tag1)
    for i in range(0, len(encrypted_key_1), 16):
        debug_tag -= bytes_to_poly(encrypted_key_1[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16)
        debug_tag += bytes_to_poly(encrypted_key_2[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16)
    print("Debug Tag: ", debug_tag)
    debug_tag = poly_to_bytes(debug_tag)
    assert(debug_tag.hex() == ct_2_tag)
    sign(tn, ct2, debug_tag.hex())
    """

    # Subtract c blocks, according to the the positioning of the c blocks (e.g. c_0 should be hashkey^4, etc.)
    # Since there are 3 blocks, we subtract out the c_0 to c_2 terms and re-add the c_0' to c_2' terms
    encrypted_key_3 = chosen_ct
    encrypted_key_3 += b'\x00' * (-(len(encrypted_key_3)) % 8)
    forged_tag = bytes_to_poly(tag1)
    for i in range(0, len(ct1), 16):
        forged_tag -= bytes_to_poly(encrypted_key_1[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16)
        forged_tag += bytes_to_poly(encrypted_key_3[i:i + 16]) * hashkey_poly ** (num_blocks - i // 16)
        
    # print("Forged Tag: ", forged_tag)
    forged_tag = poly_to_bytes(forged_tag)
    sign(tn, chosen_ct.hex(), forged_tag.hex())

    return forged_tag

"""
To run this attack, please install Sagemath and run the following commands (in Sage shell)
load("poly.sage")
load("solve.py")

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

        privkey = ''
        
        # Get the encrypted private key
        encrypted_pk, pk_tag = get_encrypted_pk(tn)

        # Get the encrypted private key a second time to have the server generate two encryptions with the same nonce
        encrypted_pk_diff, pk_tag_diff = get_encrypted_pk(tn)

        # Flip bits of the key to get the flag
        disturb_hex = '00' * 31 + '01' # LSB
        disturb_bytes = bytes.fromhex(disturb_hex)

        print("Flipping bits of the private key and forging MAC tags...")

        for i in range(32 * 8): # 32 bytes * 8 bits per byte
            shifted_disturb = int.from_bytes(disturb_bytes, byteorder='big') << i
            shifted_disturb_bytes = shifted_disturb.to_bytes(32, byteorder='big')
            flip = shifted_disturb_bytes.ljust(32,b'\0')
            # Pad with 0's afterwards until length of ct1
            flip = flip.ljust(len(encrypted_pk), b'\0')
            # Enclave will decrypt the private key and sign the message (using the flipped bit)
            encrypted_flip_priv = bytes([_a ^ _b for _a, _b in zip(bytes.fromhex(encrypted_pk), flip)])
            
            # print("Encrypted Flip Priv:", encrypted_flip_priv.hex())

            # Sign a message with the disturbed private key
            # Use hashkey to forge MACs for ciphertexts
            forged_tag = forge_tag(tn, encrypted_pk, pk_tag, encrypted_pk_diff, pk_tag_diff, encrypted_flip_priv)
            # print("Forged Tag:", forged_tag.hex())
            sig = sign(tn, encrypted_flip_priv.hex(), forged_tag.hex())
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
        print("Flag:", enter_backstage(tn, privkey.to_hex()))
        
if __name__ == "__main__":
    bit_flip_attack()