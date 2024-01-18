#!/bin/bash

kill_port_process() {
    local port=$1
    local pid=(`lsof -t -i :$port`)

    if [ ! -z "$pid" ]; then
        kill -9 $pid
    fi
}

kill_port_process 1337
kill_port_process 1338

socat TCP4-LISTEN:1337,reuseaddr,fork EXEC:"python3 deputy.py" &
python3 app.py
