import json
import random
import hashlib
from binascii import unhexlify
from telnetlib import Telnet

HOST = ("127.0.0.1", 4446)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')

def keygen(tn: Telnet) -> str:
    """Get the keys from the server."""
    write(tn, {'method': 'keygen'})
    response = read(tn)
    # print(response)
    
    private_key = response.get('private_key')
    public_key = response.get('public_key')
    # print("Private Key:", private_key)
    # print("Public Key:", public_key)

    return private_key, public_key

def hash(data):
    """Hash the given data using SHA-256 and return the bytes."""
    return hashlib.sha256(data.encode()).hexdigest()

def hashb(data):
    """Hash the given data using SHA-256 and return the bytes."""
    return hashlib.sha256(data.encode()).digest()

def sign(tn: Telnet, message):
    write(tn, {'method': 'sign', 'message': message})
    response = read(tn)
    print("Response:", response)

    return response.get('message')

def verify(tn: Telnet, message, signature):
    write(tn, {'method': 'verify', 'message': message, 'signature': signature})
    response = read(tn)
    print("Response:", response)
    print("Flag:", response.get('message'))

    return response.get('message')

def forge_signature():
    with Telnet(*HOST) as tn:
        welcome = read(tn)
        print(welcome.get('message'))
        message = "{'admin': true}".encode().hex()
        signature = sign(tn, message)

        verify(tn, message, signature)

if __name__ == "__main__":
    forge_signature()