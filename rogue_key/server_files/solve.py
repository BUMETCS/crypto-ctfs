import json
import random
from telnetlib import Telnet
from py_ecc.bls import G2ProofOfPossession as bls_pop
from py_ecc.bls.g2_primitives import pubkey_to_G1, G1_to_pubkey
from py_ecc.optimized_bls12_381.optimized_curve import Z1, add, neg

# Change depending on wherever the server is running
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
    
def register(tn: Telnet, public_key):
    write(tn, {'method': 'register', 'public_key': public_key})
    response = read(tn)
    print("Response:", response)
    print("Enrolled Public Key:", response.get('message'))

    return response.get('message')
    
def verify_aggregate_signature(tn: Telnet, signature):
    write(tn, {'method': 'verify', 'message': 'test'.encode().hex(), 'signature': signature.hex()})
    response = read(tn)
    print("Response:", response)
    print("Flag:", response.get('message'))

    return response.get('message')
    
def sum_public_keys(pks):
    try:
        assert len(pks) >= 1, "Insufficient number of PKs. (n < 1)"
    except Exception as e:
        print(e)
        return False

    aggregate = Z1  # Seed with the point at infinity
    for pk in pks:
        pubkey_point = pubkey_to_G1(pk)
        aggregate = add(aggregate, pubkey_point)
    return G1_to_pubkey(aggregate)

def forge_rogue_key(victim_pks):
    # Sum the victim public keys
    summed_victims_pk = sum_public_keys(victim_pks)

    # Generate a random private key 'a'
    rand_private_key = random.randint(1, 52435875175126190479447740508185965837690552500527637822603658699938581184513 - 1)
    rand_pubkey = bls_pop.SkToPk(rand_private_key)

    # A = a * G1 - (X1 + X2)
    rogue_point = add(pubkey_to_G1(rand_pubkey), neg(pubkey_to_G1(summed_victims_pk)))

    rogue_pk = G1_to_pubkey(rogue_point)

    assert(bls_pop.KeyValidate(rogue_pk) == True, "Invalid rogue public key")
    print("Forged valid rogue public key: ", rogue_pk.hex())

    return rand_private_key, rogue_pk

"""
We can forge a committee signature by
1. Summing the victim public keys
2. Generating a random private key 'a' such that the new key 'cancels out' the victim public keys
3. Register the rogue public key
4. Sign a message using the rogue key, and verify the signature
"""
def rogue_key_attack():
    with Telnet(*HOST) as tn:
        pks = get_pks(tn)
        pks = [bytes.fromhex(pk) for pk in pks]
        for pk in pks:
            assert(bls_pop.KeyValidate(pk) == True, "Invalid rogue public key")
        print("Pubkeys valid, forging")

        # Forge a key such that the key is A = a * G1 - X (such that it cancels out the two other public keys)
        rand_private_key, rogue_pubkey = forge_rogue_key(pks)

        # Register the rogue pubkey
        register(tn, rogue_pubkey.hex())

        # Sign the test message using the rogue key
        test_message = 'test'.encode()
        rogue_signature = bls_pop.Sign(rand_private_key, test_message)

        # Verify the aggregate signature
        verify_aggregate_signature(tn, rogue_signature)

if __name__ == "__main__":
    rogue_key_attack()