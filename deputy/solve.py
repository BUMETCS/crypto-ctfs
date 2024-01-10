from telnetlib import Telnet
import json

# Configuration
HOST = ("127.0.0.1", 4447)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')
    
def insert_user(tn: Telnet, username, address, aad = None):
    write(tn, {'method': 'insert', 'username': username, 'address': address, 'aad': aad})
    res = read(tn)
    print(res)
    

def get_encrypted_address(tn: Telnet, username):
    write(tn, {'method': 'get_encrypted', 'username': username})
    res = read(tn)
    print(res)
    return res['message'], res['tag'], res['nonce']

def get_decrypted_address(tn: Telnet, username):
    write(tn, {'method': 'get_decrypted', 'username': username})
    res = read(tn)
    print(res)
    

def update_address(tn: Telnet, username, new_encrypted_address, tag, nonce):
    write(tn, {'method': 'update', 'username': username, 'address': new_encrypted_address, 'tag': tag, 'nonce': nonce})
    res = read(tn)
    print(res)

def read_welcome_message(tn):
    welcome = read(tn)
    print(welcome.get('message'))    

def confused_deputy_attack():
    with Telnet(*HOST) as tn:
        # Add a user
        read_welcome_message(tn)

        insert_user(tn, 'user1', '1')

        # Copy encrypted address from user2
        encrypted_addr, tag, nonce = get_encrypted_address(tn, 'user2')

        # Update user1's address with user2's encrypted data
        update_address(tn, 'user1', encrypted_addr, tag, nonce)

        # Retrieve user1's decrypted address (which is now user2's address)
        get_decrypted_address(tn, 'user1')

if __name__ == '__main__':
    confused_deputy_attack()