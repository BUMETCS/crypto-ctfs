from telnetlib import Telnet
import json

# Configuration
HOST = ("127.0.0.1", 1337)

def read(tn: Telnet) -> dict:
    msg = tn.read_until(b"\n")
    return json.loads(msg)

def write(tn: Telnet, msg: dict):
    tn.write(json.dumps(msg).encode() + b'\n')
    
def insert_user(tn: Telnet, username, password, address, secret, aad = None):
    write(tn, {'method': 'insert', 'username': username, 'password': password, 'address': address, 'secret': secret, 'aad': aad})
    res = read(tn)
    print(res)

def get_encrypted_address(tn: Telnet, username):
    write(tn, {'method': 'get_encrypted_address', 'username': username})
    res = read(tn)
    print(res)
    return res['message'], res['tag'], res['nonce']

def get_encrypted_secret(tn: Telnet, username):
    write(tn, {'method': 'get_encrypted_secret', 'username': username})
    res = read(tn)
    print(res)
    return res['message'], res['tag'], res['nonce']

def update_address(tn: Telnet, username, password, new_encrypted_address, tag, nonce):
    write(tn, {'method': 'update_address', 'username': username, 'password': password, 'address': new_encrypted_address, 'tag': tag, 'nonce': nonce})
    res = read(tn)
    print(res)

def read_welcome_message(tn):
    welcome = read(tn)
    print(welcome.get('message'))    

def get_from_webapp_user(username, password):
    import requests
    url = f"http://127.0.0.1:1338/users/{username}"
    data = {"password": password}
    response = requests.get(url, json=data)
    print(response.json())
    return response.json()


def confused_deputy_attack():
    with Telnet(*HOST) as tn:
        read_welcome_message(tn)

        # Add a user
        insert_user(tn, 'user1', 'pw', '1', 'test')

        # Copy encrypted secret from user2
        encrypted_secret, secr_tag, secr_nonce = get_encrypted_secret(tn, 'user2')

        # Swap user1's encrypted address with user2's encrypted secrets
        update_address(tn, 'user1', 'pw', encrypted_secret, secr_tag, secr_nonce)

        # Retrieve user1's decrypted address (which is now user2's address)
        # Use a call to the app to decrypt the address
        get_from_webapp_user('user1', 'pw')

if __name__ == '__main__':
    confused_deputy_attack()