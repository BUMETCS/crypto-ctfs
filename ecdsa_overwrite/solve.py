import socket
import json
import hashlib
from telnetlib import Telnet

HOST = ("127.0.0.1", 4444)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')

def get_pk(tn: Telnet):
    welcome = read(tn)
    print(welcome.get('message'))
    write(tn, {'method': 'get_pk'})
    response = read(tn)
    print("Response:", response)
    print("Public Key:", response.get('message'))

if __name__ == "__main__":
    with Telnet(*HOST) as tn:
        get_pk(tn)
