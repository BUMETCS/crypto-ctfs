import json
import hashlib
from Crypto.Hash import RIPEMD160
from os import urandom
from binascii import unhexlify, hexlify
from server_config import flag

class Signer:
    def __init__(self, flag):
        self.flag = flag
        self.priv, self.pub = winternitz_keygen()

    def sign(self, data):
        return winternitz_sign(self.priv, data['message'])

    def get_flag(self, data):
        if winternitz_verify(data['message'], data['signature'], self.pub):
            return self.flag

        raise Exception("Data was not signed by this pubkey.")

def random_key(n=32):
    return hexlify(urandom(n))    

def prehash(data):
    """Hash the given data using RIPEMD160 and return the hex."""
    h = RIPEMD160.new()
    h.update(data)
    return h.hexdigest()

def prehashb(data):
    """Hash the given data using RIPEMD160 and return the bytes."""
    h = RIPEMD160.new()
    h.update(data)
    return h.digest()
    
def hash(data):
    """Hash the given data using SHA-256 and return the hex."""
    return hashlib.sha256(data.encode()).hexdigest()

def hashb(data):
    """Hash the given data using SHA-256 and return the bytes."""
    return hashlib.sha256(data.encode()).digest()

def winternitz_keygen(w=8):
    """Generate a Winternitz private key, public key pair."""
    priv = []
    pub = []
    
    for _ in range(256//w):
        a = str(random_key())
        priv.append(a)
        for _ in range(2**w-1):
            a = hash(a)
        pub.append(hash(a))               

    return priv, pub

def winternitz_sign(priv, message):
    """Sign a message using a Winternitz private key""" 
    signature = []
    bin_msg = prehashb(unhexlify(message))
    # Pad the message to 32 bytes.
    bin_msg = bin_msg.ljust(32, b'\x00')
    # Weak winternitz implementation: reveals s = H^m(priv) as signature
    for y in range(len(priv)):
        s = priv[y]    
        for _ in range(ord(bin_msg[y:y+1])):
            s = hash(s)
        signature.append(s)

    return signature

def winternitz_verify(message, signature, pub):
    """Verify a message using a Winternitz public key"""
    auth_msg = "{'admin': true}"
    success_message = prehash(auth_msg.encode())
    success_message = success_message.ljust(64, '0')
    if message != success_message:
        raise Exception("Invalid message content received: " + message + ". Should be " + success_message)
    
    verify = []
    bin_msg = unhexlify(message)
    
    # Weak winternitz implementation: verify pubkey == H^(256-m)(s)
    # Attacker should be able to take H(s) as signature on m+1 (for m < 256)
    for x in range(len(signature)):
        a = signature[x]
        for _ in range(256 - ord(bin_msg[x:x+1])):
            a = hash(a)
        verify.append(a)
  
    if pub != verify:
        return False

    return True

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
Welcome to Winter's Notary Service!
We offer the following methods for you to use:
- 'keygen': Generate a Winternitz keypair for you.
- 'sign(msg)': Sign a message using a provided private key.
- 'verify(msg)': Verify a message against the public key.
"""

def serve():
    signer = Signer(flag)
    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            # Generate Winternitz keypair for the user
            if msg['method'] == 'keygen':
                private_key, public_key = winternitz_keygen()
                write({'private_key': private_key, 'public_key': public_key})

            # Signs a message using a provided privkey
            elif msg['method'] == 'sign':
                write({'message': signer.sign(msg)})

            # Verify the message against the signer pubkey
            elif msg['method'] == 'verify':
                write({'message': signer.get_flag(msg)})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()