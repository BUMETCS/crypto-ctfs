import json
from py_ecc.bls import G2Basic as bls
from server_config import flag
import os

def generate_key_pair():
    private_key = bls.SkToPk(int.from_bytes(os.urandom(32), "big"))
    public_key = bls.privtopub(private_key)
    return private_key, public_key

class SignCommittee:
    def __init__(self, flag, members_max, public_keys):
        self.flag = flag
        self.public_keys = public_keys
        self.members_max = members_max

    def register(self, key):
        """Register a new signer."""
        if len(self.signers) < self.members_max:
            self.signers.append(key)

    def get_pks(self):
        """Get the list of all public keys from the server."""
        return self.public_keys

    def verify_aggregate_signature(self, message, signature):        
        """Verify an aggregate signature of a message"""
        try:
            # Aggregate public keys
            aggregated_public_key = bls.aggregate_pubkeys(self.public_keys)

            if (bls.verify(message, aggregated_public_key, signature)):
                return self.flag
            else:
                return "Invalid signature"
            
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
WIP
"""

def serve():
    # TODO: Initialize with n-1 keys
    init_keys = []
    for _ in range(2):
        public_key = generate_key_pair()
        init_keys.append(public_key)
    signer = SignCommittee(flag, 3, init_keys)
    
    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

            if msg['method'] == 'register':
                signer.register(msg['public_key'])
                write({'message': 'Public key registered'})
            elif msg['method'] == 'verify':
                result = signer.verify_aggregate_signature(msg['message'], msg['signature'])
                write({'message': result})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    serve()
