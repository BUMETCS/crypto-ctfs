import json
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

def pad_message(message):
    """Pad the message to 32 bytes."""
    return message + b'\x00' * (32 - len(message))

def forge_signature():
    with Telnet(*HOST) as tn:
        welcome = read(tn)
        print(welcome.get('message'))
        # TODO: Shift this back a few bytes?
        message = "{'admin': true}".encode()
        padded_message = pad_message(message)
        message_hex = padded_message.hex()
        print(message_hex)

        signature = sign(tn, message_hex)

        # Produce H(s) as signature on m+1 (for m < 256)
        forged_sig = []
        for sig_component in signature:
            sig_component = hash(sig_component)
            forged_sig.append(sig_component)

        # Increment each byte of the message by 1
        incremented_bytes = []
        for byte in padded_message:
            incremented_bytes.append(chr(byte + 1))

        incremented_bytes = "".join(incremented_bytes).encode().hex()
        print(incremented_bytes)

        verify(tn, incremented_bytes, forged_sig)

if __name__ == "__main__":
    forge_signature()