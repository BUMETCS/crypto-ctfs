import socket
import json
import hashlib

from flipped import FlagSigner
from telnetlib import Telnet

HOST = ("127.0.0.1", 4444)

def read(tn : Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn : Telnet, msg : dict):
    tn.write(json.dumps(msg).encode() + b'\n')


def verify_message(tn) -> bool:
    welcome = read(tn)
    print(welcome)
    write(tn, {"op": "get_flag", "key": "95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1"})
    success = read(tn)
    if (success):
        print(read(tn))
    return success

if __name__ == "__main__":
    with Telnet(*HOST) as tn:
        msg = b'Gimme!'
        write(tn, {"method": "enroll", "message": msg.hex(), "disturb": "00"})
        assert verify_message(tn) == True
