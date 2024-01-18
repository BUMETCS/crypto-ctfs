import json
import hashlib
from Crypto.Hash import RIPEMD160
from binascii import unhexlify
from telnetlib import Telnet

# Change depending on wherever the server is running
HOST = ("127.0.0.1", 1337)
h = RIPEMD160.new()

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
    """Hash the given data using SHA-256 and return the hex."""
    return hashlib.sha256(data.encode()).hexdigest()

def hashb(data):
    """Hash the given data using SHA-256 and return the bytes."""
    return hashlib.sha256(data.encode()).digest()

def hash160(data):
    """Hash the given data using RIPEMD160 and return the hex."""
    h = RIPEMD160.new()
    h.update(data)
    return h.hexdigest()

def hash160b(data):
    """Hash the given data using RIPEMD160 and return the bytes."""
    h = RIPEMD160.new()
    h.update(data)
    return h.digest()

def sign(tn: Telnet, message):
    write(tn, {'method': 'sign', 'message': message})
    response = read(tn)
    # print("Response:", response)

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

def hex_to_ascii(hex_value):
    """Convert a hex value to ASCII."""
    return bytes.fromhex(hex_value).decode('utf-8')

def read_welcome_message(tn):
    welcome = read(tn)
    print(welcome.get('message'))

def prepare_message(message):
    message = message.encode()
    padded_message = pad_message(message)
    return padded_message.hex()

def calculate_increments(signed_message, target_hex):
    hash_bytes = bytes.fromhex(signed_message)
    target_hash_bytes = bytes.fromhex(target_hex)

    # Ensure that the target hash is larger than the signed message hash
    assert all(target_byte > hash_byte for target_byte, hash_byte in zip(target_hash_bytes, hash_bytes)), "Target hash is not larger than signed message hash"

    increments = []
    for signed_byte, target_byte in zip(hash_bytes, target_hash_bytes):
        increments.append(target_byte - signed_byte)
    return increments

"""
Since the Winternitz signature server doesn't use a checksum, let's forge a signature!
"""
def forge_signature_on_message(signature, increments, start_index, end_index):
    forged_sig = []
    for i, sig_component in enumerate(signature):
        if start_index <= i < end_index:
            for _ in range(increments[i - start_index]):
                sig_component = hash(sig_component)
        forged_sig.append(sig_component)
    return forged_sig

def send_forged_message(tn, incremented_bytes, forged_sig):
    verify(tn, incremented_bytes, forged_sig)

"""
The signature server signs the prehash of whatever message we send it
This complicates the signature forgery slightly, because we won't be able to directly forge a signature using a more arbitrary message
(i.e. forging a signature on "{'admin': true}" using something more simple like "{'admin': aaaa}" won't work)
We'll have to find a specific message for which every byte of the hash is less than the corresponding byte of the target hash
"""
def find_valid_message(target_hash):
    base_message = "Message"
    counter = 0

    while True:
        test_message = f"{base_message}{counter}".encode()
        hashed = hash160b(test_message)

        if all(h_byte < t_byte for h_byte, t_byte in zip(hashed, target_hash)):
            return test_message, hashed

        counter += 1

"""
To forge a signature given that there's no Winternitz checksum, we'd need to:
1. Find a message m such that H(m) < H(target)
2. Find how many times we need to increment each individual byte of H(m) to get to H(target)
3. The number of increments ends up being the number of times we need to hash the signature to get the signature for H(target)

This is because the Winternitz signature works off of hashing a message a set number of times,
meaning that verification for the plaintext portion would be a consistent process.
Producing a signature for H(target) can thus be done by hashing the Winternitz chunks of a forged message an additional `x` number of times.
Adding the checksum would make the hashing process inconsistent, and thus we wouldn't be able to forge a signature. 
"""
def forge_signature():
    with Telnet(*HOST) as tn:
        read_welcome_message(tn)
        
        # Use the function to find a valid message m such that H(m) < H(target)
        target = "{'admin': true}"
        h_target_bytes = hash160b(unhexlify(target.encode().hex()))
        m_bytes, signed_message_bytes = find_valid_message(h_target_bytes)
        m_hex = m_bytes.hex()
        signed_message = signed_message_bytes.hex()
        print("m: " + m_hex)
        print("H(m): " + signed_message)
        print("H(target): " + h_target_bytes.hex())

        signature = sign(tn, m_hex)

        # Taking H(m), we can now try to increment each individual byte of H(m) to get to H(target)
        # We then apply hash() for every time we increment a byte accordingly to get the signature for H(target)
        h_target_hex = h_target_bytes.hex()
        increments = calculate_increments(signed_message, h_target_hex)
        print("Increments:", increments)

        # Calculate message to forge signature for to ensure that the signature verifies
        # Here we confirm the H(m) post increments ends up being H(target)
        incremented_bytes = bytearray()
        for i, byte in enumerate(signed_message_bytes):
            incremented_bytes.append(byte + increments[i])
        assert incremented_bytes.hex() == h_target_hex, "Incremented bytes do not match target hash"
        incremented_bytes = incremented_bytes.ljust(32, b'\x00')

        # Match the hashing to the incremented bytes
        # Produce H(s) as signature on m+1 (for m < 256)
        start_index = 0
        end_index = 20
        forged_sig = forge_signature_on_message(signature, increments, start_index, end_index)

        print("Forged sig:", forged_sig)
        ans_sig = sign(tn, "{'admin': true}".encode().hex())
        print("Actual sig:", ans_sig)

        # Send the forged message to the server
        send_forged_message(tn, incremented_bytes.hex(), forged_sig)
        


if __name__ == "__main__":
    forge_signature()