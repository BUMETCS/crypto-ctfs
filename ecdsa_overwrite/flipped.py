import base64
import hashlib
import json
import os

from base64 import b64encode
from coincurve import PublicKey, PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from server_config import flag

# Signing key
PRIV = '95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1'
aad = b''
# Generate a random AES-GCM hash key
key = get_random_bytes(16)
cipher = AES.new(key, AES.MODE_GCM)
key = AESGCM.generate_key(bit_length=128)
nonce = b64encode(cipher.nonce).decode('utf-8')
# TODO: 2 Cyphertexts, same nonce
# Use AAD?

class FlagSigner:
    def __init__(self, flag):
        self.flag = flag
        self.priv = PrivateKey(bytes.fromhex(PRIV))
        self.pub = PublicKey.from_secret(bytes.fromhex(PRIV))

    # TODO: Add 'priv-key-regen' thing where it just takes priv key + time 
    def get_encrypted_pk(self):
        # Fetches the encrypted signing key (encrypted via. the AES-GCM hash key)
        ct_bytes = cipher.encrypt(self.priv.secret)
        return ct_bytes.hex()
    
    # TODO: Allow users to sign messages with the same nonce
    # TODO: Enable flagsigner to generate two different messages
    def get_pubkey(self):
        return self.pub.format().hex()
    
    def encrypt(self, data):
        return encrypt(data)
    
    def sign(self, data):
        # Enclave takes in an encrypted private key for signing
        # Correct bit flipping and encryption is done by the attacker
        # Encrypted privkey
        encrypted_privkey = data['encrypted_privkey']
        message = bytes.fromhex(data['message'])
        # Enclave will decrypt the encrypted private key (using the AES-GCM hash key) 
        # and sign the message 
        secret = decrypt(encrypted_privkey)
        # TODO: Add recovery for GCM hashkey
        decrypted_privkey = PrivateKey(secret)
        sig = decrypted_privkey.sign(message)

        return str(sig.hex())
    
    def get_flag(self, data):
        #TODO: Add a flag to check if the tag has been changed
        # Return the flag if the submission is the plaintext signing key     
        if data['key'] == PRIV:
            return self.flag

        raise Exception("Private key is not valid")

# Counter mode encrypt
def encrypt(pt):
    cipher.encrypt(pt)

# Counter mode decrypt
def decrypt(ct_bytes):
    ct = b64encode(bytes.fromhex(ct_bytes)).decode('utf-8')
    ct = base64.b64decode(ct)
    decrypt_cipher = AES.new(key, AES.MODE_CTR, nonce=cipher.nonce)
    return decrypt_cipher.decrypt(ct)

"""
AES GCM Encrypt / Decrypt
def encrypt(hash_key, data):
    # Fixed nonce for simplicity
    aesgcm = AESGCM(hash_key)
    return aesgcm.encrypt(nonce, data, aad)

def decrypt(hash_key, data):
    aesgcm = AESGCM(hash_key)
    return aesgcm.decrypt(nonce, data, aad)
"""
    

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
    signer = FlagSigner(flag)

    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            if msg['method'] == 'sign':
                write({'message': signer.sign(msg)})
            elif msg['method'] == 'get_pubkey':
                write({'message': signer.get_pubkey()})
            elif msg['method'] == 'get_encrypted_pk':
                write({'message': signer.get_encrypted_pk()})
            elif msg['method'] == 'encrypt':
                write({'message': signer.encrypt(msg)})
            elif msg['method'] == 'get_flag':
                write({'message': signer.get_flag(msg)})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    serve()
