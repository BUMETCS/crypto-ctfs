#!/bin/bash
./serve.sh ecdsa_overwrite/flipped.py 4444 &> ecdsa_overwrite.log &
# ./serve.sh rogue_key/rogue.py 4445 &> ecdsa_overwrite.log &
wait