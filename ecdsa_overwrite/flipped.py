import base64
import hashlib
import json
import os

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from coincurve import PublicKey, PrivateKey
from server_config import flag

HASH_NAME = "SHA512"
IV_LENGTH = 12
ITERATION_COUNT = 65535
KEY_LENGTH = 32
SALT_LENGTH = 16
TAG_LENGTH = 16

PRIV = '95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1'

class FlagSigner:
    def __init__(self, flag, priv):
        self.flag = flag
        # AES-GCM encrypted private-key
        self.priv = encrypt("hash key", priv)
        self.pub = PublicKey.from_secret(bytes.fromhex(priv))

    def get_pk(self):
        return self.pub.format().hex()
    
    # TODO: Register key function that allows CTFer to bloat the counters.
    # TODO: Split out the flip_priv stuff
    def sign(self, data):
        # Flip a bit in the encrypted private key
        flip = bytes.fromhex(data['disturb'])
        message = bytes.fromhex(data['message'])
        flip = flip.ljust(32,b'\0')

        # TODO: Sharding private key
        # TODO: Something that generates garbage keys
        # TODO: Fix the flipping semantic such that we don't need to decrypt whenever we flip.
        flip_priv = PrivateKey(bytes([_a ^ _b for _a, _b in zip(bytes.fromhex(decrypt("hash key", self.priv)), flip)]))
        sig = flip_priv.sign(message)

        return str(sig.hex())
    
    def get_flag(self, data):   
        # Return the flag if the submission is the plaintext privkey     
        if data['key'] == PRIV:
            return self.flag

        raise Exception("Private key is not valid")
    

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

def encrypt(password, plain_message):
    salt = get_random_bytes(SALT_LENGTH) 
    iv = get_random_bytes(IV_LENGTH)

    secret = get_secret_key(password, salt)

    cipher = AES.new(secret, AES.MODE_GCM, iv)

    encrypted_message_byte, tag = cipher.encrypt_and_digest(
        plain_message.encode("utf-8")
    )
    cipher_byte = salt + iv + encrypted_message_byte + tag

    encoded_cipher_byte = base64.b64encode(cipher_byte)
    return bytes.decode(encoded_cipher_byte)

def decrypt(password, cipher_message):
    decoded_cipher_byte = base64.b64decode(cipher_message)

    salt = decoded_cipher_byte[:SALT_LENGTH]
    iv = decoded_cipher_byte[SALT_LENGTH : (SALT_LENGTH + IV_LENGTH)]
    encrypted_message_byte = decoded_cipher_byte[
        (IV_LENGTH + SALT_LENGTH) : -TAG_LENGTH
    ]
    tag = decoded_cipher_byte[-TAG_LENGTH:]
    secret = get_secret_key(password, salt)
    cipher = AES.new(secret, AES.MODE_GCM, iv)

    decrypted_message_byte = cipher.decrypt_and_verify(encrypted_message_byte, tag)
    return decrypted_message_byte.decode("utf-8")

def get_secret_key(password, salt):
    return hashlib.pbkdf2_hmac(
        HASH_NAME, password.encode(), salt, ITERATION_COUNT, KEY_LENGTH
    )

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
