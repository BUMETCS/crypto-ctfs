# syntax=docker/dockerfile:1
FROM python:3.10-bullseye

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update
RUN apt-get install -y socat

COPY . .

EXPOSE 1337

# And any other ports for other ctf challenges...
CMD "./serve_all.sh"

# Define the command to run socat
ENTRYPOINT ["socat", "TCP4-LISTEN:1337,reuseaddr,fork", "EXEC:python3 /app/winternitz.py"]