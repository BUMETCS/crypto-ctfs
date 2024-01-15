import base64
import hashlib
import json
import os
import datetime
import sys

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
# Fixed nonce
nonce = cipher.nonce

class FlagSigner:
    def __init__(self, flag):
        self.flag = flag
        self.priv = PrivateKey(bytes.fromhex(PRIV))
        self.pub = PublicKey.from_secret(bytes.fromhex(PRIV))

    def get_encrypted_pk(self):
        """Fetches the encrypted signing key (encrypted via. the AES-GCM hash key)"""
        current_time = datetime.datetime.now().time()
        ct_bytes, tag_bytes = encrypt(self.priv.secret + str(current_time).encode())
        return ct_bytes.hex(), tag_bytes.hex()
    
    def get_pubkey(self):
        return self.pub.format().hex()

    def get_rootkey(self):
        return key.hex()

    def sign(self, data):
        """Sign a message with the encrypted private key."""
        encrypted_privkey = data['encrypted_privkey']
        message = bytes.fromhex(data['message'])

        # Enclave will decrypt the encrypted private key (using the AES-GCM hash key) and sign the message 
        secret = decrypt(encrypted_privkey, data['tag'])

        # Strip off everything after the 32nd byte (i.e. strip the timestamp) to extract the private key
        secret = secret[:32]
        
        decrypted_privkey = PrivateKey(secret)
        sig = decrypted_privkey.sign(message)

        return str(sig.hex())
    
    def enter_backstage(self, data):
        """Enter the backstage area with the private key."""  
        if data['key'] == PRIV:
            return self.flag

        raise Exception("Private key is not valid")

def encrypt(pt):
    """GCM encrypt - build the encryption cypher after initialization."""
    encrypt_cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    encrypt_cipher.update(aad)
    return encrypt_cipher.encrypt_and_digest(pt)

def decrypt(ct_hex, tag_hex):
    """GCM decrypt - build the decryption cypher after initialization."""
    ct = b64encode(bytes.fromhex(ct_hex)).decode('utf-8')
    ct = base64.b64decode(ct)
    print(ct.hex(), file=sys.stderr)
    tag = b64encode(bytes.fromhex(tag_hex)).decode('utf-8')
    tag = base64.b64decode(tag)
    print(tag.hex(), file=sys.stderr)
    decrypt_cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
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

Use the following methods:
- get_pubkey(): Get the public key of the signer
- get_encrypted_pk(): Get the encrypted private key of the signer
- sign(encrypted_privkey, message, tag): Sign a message with the encrypted private key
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
            elif msg['method'] == 'enter_backstage':
                write({'message': signer.enter_backstage(msg)})
            # DEBUG
            # elif msg['method'] == 'get_rootkey':
            #     write({'message': signer.get_rootkey()})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
