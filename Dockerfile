# Host all at the same time
# syntax=docker/dockerfile:1
FROM python:3.10-bullseye

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update
RUN apt-get install -y socat

COPY . .

EXPOSE 4444
EXPOSE 4445
EXPOSE 4446
EXPOSE 4447

# And any other ports for other ctf challenges...
CMD "./serve_all.sh"
