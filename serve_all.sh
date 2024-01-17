#!/bin/bash
# For local testing.
./serve.sh ecdsa_overwrite/flipped.py 4444 &> ecdsa_overwrite.log &
./serve.sh rogue_key/rogue.py 4445 &> rogue_key.log &
./serve.sh winternitz/winternitz.py 4446 &> winternitz.log &
./serve.sh deputy/deputy.py 4447 &> deputy.log &
wait