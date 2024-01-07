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

def hex_to_ascii(hex_string):
    ascii_string = ''.join(chr(int(hex_string[i:i+2], 16)) for i in range(0, len(hex_string), 2))
    return ascii_string

def forge_signature():
    with Telnet(*HOST) as tn:
        welcome = read(tn)
        print(welcome.get('message'))
        
        m = "{'admin': aaaa}"
        message = m.encode()
        padded_message = pad_message(message)
        message_hex = padded_message.hex()
        print(message_hex)

        signature = sign(tn, message_hex)

        # Convert the message to a list of ASCII values
        ascii_values = [ord(char) for char in m]
        target = "true"
        start_index = m.find('aaaa')
        end_index = start_index + len('aaaa')

        # Increment each byte of the message
        increments = []
        for i in range(start_index, end_index):
            increment = ord(target[i - start_index]) - ord('a')
            increments.append(increment)
            ascii_values[i] += increment
        print(increments)

        # Apply increments to the padded message bytes
        incremented_bytes = []
        for i, byte in enumerate(padded_message):
            if i >= start_index and i < end_index:
                # Increment the byte and convert back to character
                incremented_bytes.append(chr(byte + increments[i - start_index]))
            else:
                # Keep the byte as is
                incremented_bytes.append(chr(byte))

        # Match the hashing to the incremented bytes
        # Produce H(s) as signature on m+1 (for m < 256)
        forged_sig = []
        for i, sig_component in enumerate(signature):
            if i >= start_index and i < end_index:
                # Hash the sig component by the amount in increments array
                for _ in range(increments[i - start_index]):
                    sig_component = hash(sig_component)
            forged_sig.append(sig_component)

        incremented_bytes = "".join(incremented_bytes).encode().hex()

        print("Forged sig:", forged_sig)
        print("Sending forged message: ", hex_to_ascii(incremented_bytes))

        verify(tn, incremented_bytes, forged_sig)

if __name__ == "__main__":
    forge_signature()