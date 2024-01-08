import json
from coincurve import PublicKey, verify_signature, PrivateKey
from telnetlib import Telnet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from server_config import flag

HOST = ("127.0.0.1", 4444)
CURVE_ORDER_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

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
    # print(response)
    print("Public Key:", response.get('message'))

    return response.get('message')

def get_encrypted_pk(tn: Telnet):
    """Get the encrypted private key from the server."""
    write(tn, {'method': 'get_encrypted_pk'})
    response = read(tn)
    print(response);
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

def negate_point(public_key):
    """Negate a PublicKey point."""
    key_bytes = public_key.format(compressed=False)
    # Extract coordinates (skip the first byte, which is 0x04)
    x = int.from_bytes(key_bytes[1:33], 'big')
    y = int.from_bytes(key_bytes[33:], 'big')
    negated_y = (-y) % CURVE_ORDER_P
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
        pk = get_pubkey(tn)
        pk = PublicKey(bytes.fromhex(pk))
        privkey=""
        
        # Get the encrypted private key
        encrypted_pk, pk_tag = get_encrypted_pk(tn)

        # Get the encrypted private key a second time to have the server generate two encryptions with the same nonce
        encrypted_pk_diff, pk_tag_diff = get_encrypted_pk(tn)

        # a0 || a1 || c0 || c1 || c2 || (len(AD) || len(C)) || t
        # Get the hashkey
        xor_result = bytes(a ^ b for a, b in zip(bytes.fromhex(encrypted_pk), bytes.fromhex(encrypted_pk_diff)))
        print("XOR'd cts:", xor_result.hex())

        # Blank associated data
        associated_data = b''
        print(sage.kronecker_symbol(3,5))

        # Flip bits of the key to get the flag
        disturb_hex = '00' * 31 + '01' # LSB
        disturb_bytes = bytes.fromhex(disturb_hex)

        for i in range(32 * 8): # 32 bytes * 8 bits per byte
            shifted_disturb = int.from_bytes(disturb_bytes, byteorder='big') << i
            shifted_disturb_bytes = shifted_disturb.to_bytes(32, byteorder='big')
            flip = shifted_disturb_bytes.ljust(32,b'\0')
            # Enclave will decrypt the private key and sign the message (using the flipped bit)
            flip_priv = PrivateKey(bytes([_a ^ _b for _a, _b in zip(bytes.fromhex(encrypted_pk), flip)]))
            
            # Sign a message with the disturbed private key
            # TODO: Pass the mac check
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
        
if __name__ == "__main__":
    bit_flip_attack()
        
