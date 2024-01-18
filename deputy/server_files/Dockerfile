# syntax=docker/dockerfile:1
FROM python:3.10-bullseye

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update
RUN apt-get install -y socat lsof

COPY . .

RUN chmod +x ./start.sh

EXPOSE 1337 
EXPOSE 1338

# Define the command to run socat
CMD ["./start.sh"]
