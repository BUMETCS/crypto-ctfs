import json

from telnetlib import Telnet
from py_ecc.bls import G2ProofOfPossession as bls_pop

HOST = ("127.0.0.1", 4445)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')

def get_pks(tn: Telnet) -> str:
    """Get the public key from the server."""
    welcome = read(tn)
    print(welcome.get('message'))
    write(tn, {'method': 'get_pks'})
    response = read(tn)
    print("All Public Keys:", response.get('message'))

    return response.get('message')
    
def register(public_key):
    with Telnet(*HOST) as tn:
        welcome = read(tn)
        print(welcome.get('message'))
        write(tn, {'method': 'register', 'public_key': public_key})
        response = read(tn)
        print("Response:", response)
        print("Enrolled Public Key:", response.get('message'))

        return response.get('message')
    
def verify_aggregate_signature(signature):
    with Telnet(*HOST) as tn:
        welcome = read(tn)
        print(welcome.get('message'))

        write(tn, {'method': 'verify', 'message': 'test'.encode().hex(), 'signature': signature.hex()})
        response = read(tn)
        print("Response:", response)
        print("Flag:", response.get('message'))

        return response.get('message')

def rogue_key_attack():
    with Telnet(*HOST) as tn:
        pks = get_pks(tn) 
        # Convert the public keys from hex to integers
        pks = [int(pk, 16) for pk in pks]

        # Forge a key such that the key is A = a * G_2 - X_1 - X_2 (such that it cancels out the two other public keys)
        rogue_key = (pks[0] + pks[1]) % 52435875175126190479447740508185965837690552500527637822603658699938581184513

        # Sign the test message using the rogue key
        test_message = 'test'.encode()
        rogue_signature = bls_pop.Sign(rogue_key, test_message)

        # Verify the aggregate signature
        verify_aggregate_signature(rogue_signature)

if __name__ == "__main__":
    rogue_key_attack()