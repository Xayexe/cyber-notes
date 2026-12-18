# Tracing a connection in Wireshark

I revisited a university networking lab on my own laptop using PowerShell and Wireshark. My goal was to explain why my gateway appeared in a DNS response and follow the connection from TCP to TLS.

## What I found

The TCP capture contains 404 frames. The DNS, TCP and TLS frame numbers below refer to this file. I reviewed ICMP separately.

| Traffic | Evidence | Interpretation |
| --- | --- | --- |
| ICMP | Four Echo Requests and four matching replies | The gateway responded to every ping during this test. |
| DNS | Frame 200 queried `chatgpt.com`. Frame 202 returned two IPv4 A records. | My router answered the query. The DNS Answers section listed the website addresses. |
| TCP | Stream 24 showed SYN, SYN-ACK and ACK in frames 203, 205 and 206. | The client and server acknowledged each other’s initial sequence numbers. |
| TLS | Frame 207 contained a Client Hello for `chatgpt.com`. | The client began TLS negotiation after establishing TCP on port 443. |

## Checking the handshake

Using Wireshark’s relative sequence numbers, I checked how each endpoint acknowledged the other’s SYN.

| Frame | Direction | Flags | Seq | Ack |
| --- | --- | --- | ---: | ---: |
| 203 | Client to server | SYN | 0 | N/A |
| 205 | Server to client | SYN, ACK | 0 | 1 |
| 206 | Client to server | ACK | 1 | 1 |

Each SYN consumes one sequence number. Frame 206 completes the handshake. Frames 228 and 234 carry FIN, ACK flags, followed by the closing ACK in frame 235.

## What I learned

I initially mistook the DNS response source for the website address. I checked the Answers section and matched one of the returned addresses to the server in TCP stream 24. That gave me a way to connect the DNS result to traffic I had captured.

## Wireshark display filters

- `icmp` shows IPv4 Echo Requests and replies alongside other ICMP messages.
- `dns.qry.name == "chatgpt.com"` isolates the exact name and excludes queries with the local search suffix.
- `tcp.stream eq 24` follows this connection. Stream numbers vary by capture.
