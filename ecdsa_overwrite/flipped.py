import json
import socket
from coincurve import PublicKey, PrivateKey
                           
FLAG = 'CSAW{un4uth3nt1c_62611843448998852163487731886312321}'
PRIV = '95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1'

class FlagSigner:
    def __init__(self, flag, priv):
        self.flag = flag
        self.priv = PrivateKey.from_hex(priv)
        self.pub = PublicKey().from_secret(bytes.from_hex(self.priv.to_hex()))

    def get_pk(self):
        return self.pub.format().hex()
    
    def sign(self, data):
        flip = bytes.fromhex(data['disturb'])
        message = bytes.fromhex(data['message'])
        flip = flip.ljust(32,b'\0')
        flip_priv = PrivateKey(bytes([_a ^ _b for _a, _b in zip(bytes.fromhex(self.priv.to_hex()), flip)]))

        sig = flip_priv.sign(message)
        return str(sig.hex())
    
    def get_flag(self, data):        
        if data['key'] == self.priv.to_hex():
            return self.flag

        raise Exception("Private key is not valid")
    

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)


WELCOME="""
Welcome to the signing session! Line up to get your digital autograph.
Please do not disturb the signer. Only the signer can enter backstage.
"""

def serve():
    try:
        signer = FlagSigner(FLAG, PRIV)

        write({'message': WELCOME})
        msg = read()
        if msg['method'] == 'get_pk':
            write({'message': signer.get_pk(msg)})
        elif msg['method'] == 'enroll':
            write({'message': signer.sign(msg)})
        elif msg['method'] == 'get_flag':
            write({'message': signer.get_flag(msg)})
        else:
            write({'error': 'Unknown method'})

    except (ValueError, TypeError, KeyError, json.decoder.JSONDecodeError):
        write({"error": "Invalid input"})

# TODO: handle connections per socket as opposed to running while True?
if __name__ == "__main__": 
    while True:
        serve()
