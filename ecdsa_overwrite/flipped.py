import base64
import hashlib
import json
import os

from coincurve import PublicKey, PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from server_config import flag

PRIV = '95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1'
aad = b''
key = AESGCM.generate_key(bit_length=128)
nonce = b'\x00' * 12

class FlagSigner:
    def __init__(self, flag, priv):
        self.flag = flag
        # AES-GCM encrypted private-key that the enclave receives on signing.
        # TODO: Allow user to provide the encrypted privkey
        self.priv = encrypt(key, bytes.fromhex(priv))
        self.pub = PublicKey.from_secret(bytes.fromhex(priv))

    def get_pk(self):
        return self.pub.format().hex()
    
    def sign(self, data):
        # Flip a bit in the encrypted private key
        # TODO: Remove this field; include GCM attack
        flip = bytes.fromhex(data['disturb'])
        message = bytes.fromhex(data['message'])
        flip = flip.ljust(32,b'\0')
        # Enclave will decrypt the private key and sign the message (using the flipped bit)
        flip_priv = PrivateKey(bytes([_a ^ _b for _a, _b in zip(decrypt(key, self.priv), flip)]))
        sig = flip_priv.sign(message)

        return str(sig.hex())
    
    def get_flag(self, data):
        # Return the flag if the submission is the plaintext privkey     
        if data['key'] == PRIV:
            return self.flag

        raise Exception("Private key is not valid")

def encrypt(hash_key, data):
    # Fixed nonce for simplicity
    aesgcm = AESGCM(hash_key)
    return aesgcm.encrypt(nonce, data, aad)

def decrypt(hash_key, data):
    aesgcm = AESGCM(hash_key)
    return aesgcm.decrypt(nonce, data, aad)

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
Welcome to the signing session! Line up to get your digital autograph.
Please do not disturb the signer. Only the signer can enter backstage.
"""

def serve():
    signer = FlagSigner(flag, PRIV)

    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            if msg['method'] == 'get_pk':
                write({'message': signer.get_pk()})
            elif msg['method'] == 'enroll':
                write({'message': signer.sign(msg)})
            elif msg['method'] == 'get_flag':
                write({'message': signer.get_flag(msg)})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    serve()
