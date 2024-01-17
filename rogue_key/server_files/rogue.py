import json
import os
import random
from py_ecc.bls import G2ProofOfPossession as bls_pop
from server_config import flag

def generate_key_pair():
    #Random key from 1 to curve order
    private_key = random.randint(1, 52435875175126190479447740508185965837690552500527637822603658699938581184513 - 1)

    public_key = bls_pop.SkToPk(private_key)
    return private_key, public_key

class SignCommittee:
    def __init__(self, flag, members_max, public_keys):
        self.flag = flag
        self.public_keys = public_keys
        self.members_max = members_max

    def register(self, key):
        """Register a new signer."""
        if len(self.public_keys) < self.members_max:
            self.public_keys.append(key)

    def get_pks(self):
        """Get the list of all public keys from the server."""
        return self.public_keys

    def verify_aggregate_signature(self, message, signature):
        """Verify an aggregate signature of a message"""
        message = bytes.fromhex(message)
        signature = bytes.fromhex(signature)
        public_keys = [bytes.fromhex(pk) for pk in self.public_keys]
        try:
            if (bls_pop.FastAggregateVerify(public_keys, message, signature)):
                return self.flag
            else:
                return "Invalid signature attempt with pubkeys" + str(self.get_pks())
            
        except Exception as e:
            print(f"Error in verifying aggregate signature: {e}")
            return False

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
You have been selected to be part of the signing committee for the new flag.
Please register your public key with the server.

The server will only accept signatures from the committee.

Use the following methods:
- register(pk): Register your public key with the server
- verify(msg, sig): Verify an aggregate signature of a message
- get_pks(): Get the list of all public keys from the server
"""

def serve():
    init_keys = []
    for _ in range(2):
        _, public_key = generate_key_pair()
        public_key = public_key.hex()
        init_keys.append(public_key)
    signer = SignCommittee(flag, 3, init_keys)
    
    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            if msg['method'] == 'register':
                signer.register(msg['public_key'])
                write({'message': 'Public key registered: ' + msg['public_key'] + '. All public keys: ' + str(signer.get_pks())})
            elif msg['method'] == 'verify':
                result = signer.verify_aggregate_signature(msg['message'], msg['signature'])
                write({'message': result})
            elif msg['method'] == 'get_pks':
                write({'message': signer.get_pks()})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
