## Python script that performs 3 way handshake
```python
#!/usr/bin/env python3

from scapy.all import *

# Set the GET request
get = 'GET / HTTP/1.0\n\n'

# Set your target
ip = IP(dst="www.google.com")

# Create a random source port
port = RandNum(1024, 65535)

# Create SYN packet
SYN = ip / TCP(sport=port, dport=80, flags="S", seq=42)

# Send SYN and receive SYN,ACK
SYNACK = sr1(SYN)

# Create ACK with GET request
ACK = ip / TCP(sport=SYNACK.dport, dport=80, flags="A", seq=SYNACK.ack, ack=SYNACK.seq + 1) / get

# SEND our ACK-GET request
reply, error = sr(ACK)

# Print the reply (Python 3 style)
print(reply.show())
```

```txt
1. Shebang
#!/usr/bin/env python3


This tells the operating system to run the script with Python 3.

Standard in Python scripts for portability.

2. Import Scapy
from scapy.all import *


Imports all functions and classes from Scapy.

Scapy allows low-level network packet crafting, sending, and sniffing.

3. Set the HTTP GET request
get = 'GET / HTTP/1.0\n\n'


This is a raw HTTP request.

It requests the root page (/) from the server using HTTP/1.0.

The \n\n signifies the end of HTTP headers.

4. Set the target IP
ip = IP(dst="www.google.com")


Creates an IP packet layer with destination "www.google.com".

This doesn’t send anything yet; it just sets up the packet structure.

5. Create a random source port
port = RandNum(1024, 65535)


Chooses a random source port between 1024 and 65535.

Ports below 1024 are privileged, so it avoids those.

RandNum generates a random number each time the script runs.

6. Create a SYN packet
SYN = ip / TCP(sport=port, dport=80, flags="S", seq=42)


Combines the IP layer with a TCP layer:

sport=port → random source port

dport=80 → HTTP port

flags="S" → SYN flag (start of TCP handshake)

seq=42 → initial sequence number (arbitrary)

This is the first step of a TCP handshake: SYN → server.

7. Send SYN and receive SYN+ACK
SYNACK = sr1(SYN)


sr1() sends the packet and waits for one response.

The server should respond with SYN+ACK, acknowledging the handshake.

SYNACK now contains the server’s response packet.

8. Create ACK packet with GET request
ACK = ip / TCP(sport=SYNACK.dport, dport=80, flags="A", seq=SYNACK.ack, ack=SYNACK.seq + 1) / get


Constructs the final ACK of the handshake and appends the GET request:

flags="A" → ACK

seq=SYNACK.ack → sequence number based on server’s acknowledgment

ack=SYNACK.seq + 1 → acknowledging the server’s SYN

/ get → adds the raw HTTP GET payload to the TCP packet

Essentially, it manually finishes the handshake and sends the HTTP request in one step.

9. Send the ACK-GET request
reply, error = sr(ACK)


sr() sends the packet and receives responses.

Returns two things:

reply → list of received packets

error → list of packets that didn’t get a response

10. Print the reply
print(reply.show())


show() is a Scapy method that prints all details of the packet, layer by layer.

This will display the server’s response to your GET request (likely the HTTP headers).

⚠️ Important Notes

Raw packet manipulation:

This script bypasses Python’s normal socket API.

It manually handles TCP handshake and HTTP request.

Might be blocked:

Modern servers like Google often block direct SYN packets from non-standard clients (anti-DDoS).

Running this may not return the expected HTTP page.

Permissions:

Crafting raw packets usually requires root/administrator privileges.

Educational use only:

Sending crafted packets to public servers can trigger security alerts.
```
