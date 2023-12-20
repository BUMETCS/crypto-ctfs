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

def verify_message(tn) -> bool:
    welcome = read(tn)
    print(welcome)
    # Temp: hardcoded solution for testing
    write(tn, {"method": "get_flag", "key": "95f39a21971c0409c617a97de0c6714a1dae175a6a9f8f939716d8f8b17a35f1"})
    response = read(tn)
    print(response)
    return "flag" in response

if __name__ == "__main__":
    with Telnet(*HOST) as tn:
        # Ensure the message and disturb are hex encoded
        msg = b'Gimme!'
        # TODO: Flesh out the message
        write(tn, {"method": "enroll", "message": msg.hex(), "disturb": "00"})
        assert verify_message(tn) == True
