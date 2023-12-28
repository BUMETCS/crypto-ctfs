import json
import os
import hashlib
import server_config

def hash(data):
    return hashlib.sha512(data).hexdigest()

def winternitz_keygen(key_size=256):
    """Generate a Winternitz private key."""
    private_key = [os.urandom(32) for _ in range(key_size)]
    public_key = [hash(priv) for priv in private_key]
    return private_key, public_key

def winternitz_sign(private_key, message):
    hashed_message = hash(message.encode())
    
    signature = []
    for byte in hashed_message:
        num_hashes = 256 - byte

        hash_result = private_key[byte]

        for _ in range(num_hashes):
            hash_result = hash(hash_result)
            
        signature.append(hash_result)
        
    return signature

def winternitz_verify(public_key, message, signature):
    hashed_message = hash(message.encode())

    if len(hashed_message) != len(signature) or len(signature) != len(public_key):
        return False
    
    for i in range(len(hashed_message)):
        num_hashes = hashed_message[i]
        hash_result = signature[i]

        for _ in range(num_hashes):
            hash_result = hash(hash_result)

        if hash_result != public_key[i]:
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
WIP
"""

def serve():    
    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            if msg['method'] == 'keygen':
                private_key, public_key = winternitz_keygen()
                write({'message': "Privkey:" + private_key + "Pubkey:" + public_key})

            elif msg['method'] == 'sign':
                signature = winternitz_sign(msg['privkey'], msg['message'])
                write({'message': signature})

            elif msg['method'] == 'verify':
                is_valid = winternitz_verify(msg['pubkey'], msg['message'], msg['signature'])
                if is_valid:
                    write({'message': 'Valid signature.'})
                else:
                    write({'message': 'Invalid signature.'})

        except Exception as e:
            write({'error': repr(e)})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    serve()