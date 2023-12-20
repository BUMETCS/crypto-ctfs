#!/bin/bash
socat TCP4-LISTEN:$2,reuseaddr,fork EXEC:"python3 $1"