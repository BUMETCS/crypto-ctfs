import base64
import hashlib
import json
import os
import datetime

from base64 import b64encode
from coincurve import PublicKey, PrivateKey
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from server_config import flag

# Signing key
PRIV = '95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1'
# Generate a random AES-GCM hash key
aad = b''
key = get_random_bytes(16)
# Init the cypher
cipher = AES.new(key, AES.MODE_GCM)
cipher.update(aad)
nonce = b64encode(cipher.nonce).decode('utf-8')
# TODO: 2 Cyphertexts, same nonce
# Use AAD?

class FlagSigner:
    def __init__(self, flag):
        self.flag = flag
        self.priv = PrivateKey(bytes.fromhex(PRIV))
        self.pub = PublicKey.from_secret(bytes.fromhex(PRIV))

    def get_encrypted_pk(self):
        # Fetches the encrypted signing key (encrypted via. the AES-GCM hash key)
        current_time = datetime.datetime.now().time()
        ct_bytes, tag_bytes = encrypt(self.priv.secret + str(current_time).encode())
        return ct_bytes.hex(), tag_bytes.hex()
    
    # TODO: Allow users to sign messages with the same nonce
    # TODO: Enable flagsigner to generate two different messages
    def get_pubkey(self):
        return self.pub.format().hex()
    
    # TODO: Test function: Remove
    def get_hashkey(self):
        return key.hex()

    def sign(self, data):
        # Enclave takes in an encrypted private key for signing
        # Correct bit flipping and encryption is done by the attacker
        # Encrypted privkey
        encrypted_privkey = data['encrypted_privkey']
        message = bytes.fromhex(data['message'])
        # Enclave will decrypt the encrypted private key (using the AES-GCM hash key) 
        # and sign the message 
        secret = decrypt(encrypted_privkey, data['tag'])
        
        decrypted_privkey = PrivateKey(secret)
        sig = decrypted_privkey.sign(message)

        return str(sig.hex())
    
    def get_flag(self, data):
        # Return the flag if the submission is the plaintext signing key     
        if data['key'] == PRIV:
            return self.flag

        raise Exception("Private key is not valid")

# GCM encrypt - build the encryption cypher after initialization.
def encrypt(pt):
    encrypt_cipher = AES.new(key, AES.MODE_GCM, nonce = cipher.nonce)
    encrypt_cipher.update(aad)
    return encrypt_cipher.encrypt_and_digest(pt)

# GCM decrypt
def decrypt(ct_hex, tag_hex):
    ct = b64encode(bytes.fromhex(ct_hex)).decode('utf-8')
    ct = base64.b64decode(ct)
    tag = b64encode(bytes.fromhex(tag_hex)).decode('utf-8')
    tag = base64.b64decode(tag)
    decrypt_cipher = AES.new(key, AES.MODE_GCM, nonce=cipher.nonce)
    return decrypt_cipher.decrypt_and_verify(ct, tag)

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
                ct_bytes, tag_bytes = signer.get_encrypted_pk()
                write({'ct': ct_bytes, 'tag': tag_bytes})
            elif msg['method'] == 'encrypt':
                write({'message': signer.encrypt(msg)})
            elif msg['method'] == 'get_flag':
                write({'message': signer.get_flag(msg)})
            elif msg['method'] == 'get_hashkey':
                write({'message': signer.get_hashkey()})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    serve()
