#!/bin/bash

socat TCP4-LISTEN:1337,reuseaddr,fork EXEC:"python3 deputy.py" &
python3 app.py
